import boto3
import json
import os
from botocore.exceptions import ClientError, NoCredentialsError

def force_personal_credentials():
    """
    Force the script to use personal credentials by bypassing instance role
    """
    print("=" * 60)
    print("   FORCING PERSONAL AWS CREDENTIALS")
    print("=" * 60)
    
    # DISABLE instance metadata service to prevent using EC2 role
    os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
    
    print("🔒 Disabled EC2 instance metadata to force personal credentials")
    
    # Method 1: Check environment variables first
    print("\nMethod 1: Checking environment variables...")
    access_key = os.environ.get('AWS_ACCESS_KEY_ID')
    secret_key = os.environ.get('AWS_SECRET_ACCESS_KEY')
    
    if access_key and secret_key:
        try:
            session = boto3.Session(
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key
            )
            
            # Test the session
            sts = session.client('sts')
            identity = sts.get_caller_identity()
            
            # Make sure it's NOT the instance role
            if 'assumed-role/PhotonImageBuilderInstance' not in identity['Arn']:
                print(f"✅ Environment variables worked!")
                print(f"   Account: {identity['Account']}")
                print(f"   User ARN: {identity['Arn']}")
                return session
            else:
                print("❌ Still getting instance role, environment variables not working")
                
        except Exception as e:
            print(f"❌ Environment variables failed: {e}")
    else:
        print("❌ No AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY in environment")
    
    # Method 2: Try to find credentials in different locations
    print("\nMethod 2: Looking for credentials files...")
    
    # Possible credential file locations
    potential_paths = [
        os.path.expanduser("~/.aws/credentials"),
        os.path.join(os.environ.get('USERPROFILE', ''), '.aws', 'credentials'),
        "C:\\Users\\ImageBuilderAdmin\\.aws\\credentials",
        # Add other user directories
        "C:\\Users\\Administrator\\.aws\\credentials",
    ]
    
    for path in potential_paths:
        if os.path.exists(path):
            print(f"✅ Found credentials file: {path}")
            try:
                # Try to read and use this credentials file
                session = boto3.Session()
                session._session.get_component('credential_resolver')._cache.clear()
                
                # Force specific credentials file
                os.environ['AWS_SHARED_CREDENTIALS_FILE'] = path
                session = boto3.Session()
                
                sts = session.client('sts')
                identity = sts.get_caller_identity()
                
                if 'assumed-role/PhotonImageBuilderInstance' not in identity['Arn']:
                    print(f"✅ Credentials file worked!")
                    print(f"   Account: {identity['Account']}")
                    print(f"   User ARN: {identity['Arn']}")
                    return session
                else:
                    print("❌ Still getting instance role")
                    
            except Exception as e:
                print(f"❌ Failed to use {path}: {e}")
        else:
            print(f"❌ No credentials file at: {path}")
    
    # Method 3: Manual input (this should always be reached now)
    print("\n" + "="*50)
    print("MANUAL CREDENTIAL INPUT REQUIRED")
    print("="*50)
    print("Since you're on an EC2 instance, we need your personal AWS credentials.")
    print("You can find these by running 'aws configure list' on your local machine,")
    print("or by checking your ~/.aws/credentials file.")
    print("")
    
    access_key = input("Enter your AWS Access Key ID: ").strip()
    if not access_key:
        print("❌ No access key provided")
        return None
        
    secret_key = input("Enter your AWS Secret Access Key: ").strip()
    if not secret_key:
        print("❌ No secret key provided")
        return None
    
    # Optional: session token for temporary credentials
    session_token = input("Enter AWS Session Token (press Enter if none): ").strip()
    session_token = session_token if session_token else None
    
    try:
        # Create session with explicit credentials
        session = boto3.Session(
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            aws_session_token=session_token
        )
        
        # Test the credentials
        sts = session.client('sts')
        identity = sts.get_caller_identity()
        
        # Verify we're NOT using the instance role
        if 'assumed-role/PhotonImageBuilderInstance' in identity['Arn']:
            print("❌ ERROR: Still getting instance role despite explicit credentials!")
            print(f"   Got ARN: {identity['Arn']}")
            return None
        
        print(f"✅ Personal credentials work!")
        print(f"   Account: {identity['Account']}")
        print(f"   User ARN: {identity['Arn']}")
        
        # Save these credentials for future use
        save_option = input("\nSave these credentials for future use? (y/n): ").strip().lower()
        if save_option == 'y':
            save_credentials_locally(access_key, secret_key, session_token)
        
        return session
        
    except Exception as e:
        print(f"❌ Personal credentials failed: {e}")
        return None

def save_credentials_locally(access_key, secret_key, session_token=None):
    """
    Save credentials to the current user's AWS credentials file
    """
    try:
        aws_dir = os.path.join(os.environ.get('USERPROFILE', ''), '.aws')
        os.makedirs(aws_dir, exist_ok=True)
        
        credentials_path = os.path.join(aws_dir, 'credentials')
        config_path = os.path.join(aws_dir, 'config')
        
        # Write credentials file
        credentials_content = f"""[default]
aws_access_key_id = {access_key}
aws_secret_access_key = {secret_key}
"""
        if session_token:
            credentials_content += f"aws_session_token = {session_token}\n"
        
        with open(credentials_path, 'w') as f:
            f.write(credentials_content)
        
        # Write basic config file
        config_content = """[default]
region = us-west-2
output = json
"""
        with open(config_path, 'w') as f:
            f.write(config_content)
        
        print(f"✅ Credentials saved to: {credentials_path}")
        print(f"✅ Config saved to: {config_path}")
        
    except Exception as e:
        print(f"❌ Failed to save credentials: {e}")

def test_bucket_access_with_personal_session(session):
    """
    Test bucket access with the personal session
    """
    bucket_name = "hoda2-ibd-sample-cases-us-west-2"
    
    print(f"\n" + "=" * 60)
    print("   TESTING BUCKET ACCESS WITH PERSONAL CREDENTIALS")
    print("=" * 60)
    
    # Test different regions
    regions_to_test = ['us-west-2', 'us-east-1', 'us-west-1', 'us-east-2']
    
    for region in regions_to_test:
        print(f"\nTesting region: {region}")
        print("-" * 30)
        
        try:
            s3_client = session.client('s3', region_name=region)
            
            # Test 1: head_bucket
            print("1. Testing bucket access... ", end="", flush=True)
            s3_client.head_bucket(Bucket=bucket_name)
            print("✅ Success")
            
            # Test 2: get bucket location
            print("2. Getting bucket location... ", end="", flush=True)
            location = s3_client.get_bucket_location(Bucket=bucket_name)
            actual_region = location['LocationConstraint'] or 'us-east-1'
            print(f"✅ Success (actual region: {actual_region})")
            
            # Test 3: list objects
            print("3. Listing objects... ", end="", flush=True)
            response = s3_client.list_objects_v2(Bucket=bucket_name, MaxKeys=5)
            object_count = response.get('KeyCount', 0)
            print(f"✅ Success ({object_count} objects)")
            
            if object_count > 0:
                print("   Sample objects:")
                for obj in response.get('Contents', []):
                    print(f"     - {obj['Key']} ({obj['Size']} bytes)")
            
            # Test 4: Check specific directories
            print("4. Checking directories:")
            for prefix in ['ibd_root/', 'ibd_cases/', 'users/', 'admin/']:
                try:
                    response = s3_client.list_objects_v2(
                        Bucket=bucket_name,
                        Prefix=prefix,
                        Delimiter="/",
                        MaxKeys=3
                    )
                    dirs = len(response.get('CommonPrefixes', []))
                    files = len(response.get('Contents', []))
                    print(f"   {prefix:<12} ✅ {dirs} dirs, {files} files")
                except Exception as e:
                    print(f"   {prefix:<12} ❌ Error: {str(e)[:30]}")
            
            # Test 5: Write test
            print("5. Testing write access... ", end="", flush=True)
            try:
                test_key = "admin/connection_test.txt"
                s3_client.put_object(
                    Bucket=bucket_name,
                    Key=test_key,
                    Body="Connection test from personal credentials"
                )
                print("✅ Can write")
                
                # Clean up
                s3_client.delete_object(Bucket=bucket_name, Key=test_key)
                print(" (cleaned up)")
                
            except Exception as e:
                print(f"❌ Cannot write: {str(e)[:50]}")
            
            print(f"\n🎉 SUCCESS! Bucket fully accessible in region: {region}")
            return region, s3_client
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            if error_code == '404':
                print("❌ Bucket not found in this region")
            elif error_code == '403':
                print("🚫 Access denied in this region")
            else:
                print(f"❌ Error: {error_code}")
        except Exception as e:
            print(f"❌ Unexpected error: {e}")
    
    print("\n❌ Bucket not accessible in any tested region")
    return None, None

if __name__ == "__main__":
    try:
        print("FORCING PERSONAL AWS CREDENTIALS (bypassing EC2 instance role)\n")
        
        # Step 1: Get personal credentials
        session = force_personal_credentials()
        
        if not session:
            print("\n❌ Could not obtain personal AWS credentials")
            print("\nTo get your credentials:")
            print("1. On your local machine, run: aws configure list")
            print("2. Or check: ~/.aws/credentials")
            print("3. Or create new ones in AWS Console → IAM → Users → [Your User] → Security credentials")
            input("\nPress Enter to exit...")
            exit(1)
        
        # Step 2: Test bucket access
        region, s3_client = test_bucket_access_with_personal_session(session)
        
        if region and s3_client:
            print(f"\n🎯 RECOMMENDED CONFIGURATION FOR YOUR SCRIPTS:")
            print("=" * 60)
            print(f"""
import boto3
import os

# Disable EC2 metadata to force personal credentials
os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'

# Create S3 client with personal credentials
s3_client = boto3.client('s3', region_name='{region}')

# Now you can use s3_client normally
bucket_name = "hoda2-ibd-sample-cases-us-west-2"
response = s3_client.list_objects_v2(Bucket=bucket_name, MaxKeys=10)
""")
        
    except KeyboardInterrupt:
        print("\n\nProcess interrupted by user")
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        import traceback
        traceback.print_exc()
    
    input("\nPress Enter to exit...")