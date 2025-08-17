import boto3
import json
from botocore.exceptions import ClientError, NoCredentialsError

def diagnose_aws_permissions():
    """
    Comprehensive AWS permissions diagnostic
    """
    print("=" * 70)
    print("   AWS PERMISSIONS DIAGNOSTIC TOOL")
    print("=" * 70)
    
    bucket_name = "hoda2-ibd-sample-cases-us-west-2"
    
    # Step 1: Check AWS Credentials
    print("1. CHECKING AWS CREDENTIALS...")
    print("-" * 40)
    
    try:
        # Get current identity
        sts_client = boto3.client('sts')
        identity = sts_client.get_caller_identity()
        
        print(f"✅ AWS Credentials Found:")
        print(f"   Account ID: {identity['Account']}")
        print(f"   User ARN:   {identity['Arn']}")
        print(f"   User ID:    {identity['UserId']}")
        
        # Extract user/role name
        arn_parts = identity['Arn'].split('/')
        if len(arn_parts) > 1:
            user_name = arn_parts[-1]
            print(f"   User Name:  {user_name}")
        
    except NoCredentialsError:
        print("❌ NO AWS CREDENTIALS FOUND!")
        print("   Run 'aws configure' to set up credentials")
        return False
    except Exception as e:
        print(f"❌ Error getting identity: {e}")
        return False
    
    # Step 2: Test Basic S3 Permissions
    print(f"\n2. TESTING BASIC S3 PERMISSIONS...")
    print("-" * 40)
    
    try:
        s3_client = boto3.client('s3')
        
        # Test list_buckets
        print("Testing s3:ListAllMyBuckets... ", end="", flush=True)
        buckets_response = s3_client.list_buckets()
        buckets = [b['Name'] for b in buckets_response['Buckets']]
        print(f"✅ Success ({len(buckets)} buckets)")
        
        # Check if target bucket is in the list
        if bucket_name in buckets:
            print(f"✅ Target bucket '{bucket_name}' found in your account!")
        else:
            print(f"❌ Target bucket '{bucket_name}' NOT found in your account")
            print("   Available buckets:")
            for bucket in buckets[:10]:  # Show first 10
                print(f"     - {bucket}")
            if len(buckets) > 10:
                print(f"     ... and {len(buckets) - 10} more")
                
    except ClientError as e:
        print(f"❌ Failed: {e.response['Error']['Code']}")
        if e.response['Error']['Code'] == 'AccessDenied':
            print("   You don't have s3:ListAllMyBuckets permission")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
    
    # Step 3: Test Specific Bucket Access
    print(f"\n3. TESTING SPECIFIC BUCKET ACCESS...")
    print("-" * 40)
    
    target_regions = ['us-west-2', 'us-east-1']  # Most likely regions
    
    for region in target_regions:
        print(f"\nTesting in region: {region}")
        
        try:
            s3_client = boto3.client('s3', region_name=region)
            
            # Test 1: head_bucket (s3:ListBucket on bucket level)
            print(f"  Testing head_bucket... ", end="", flush=True)
            s3_client.head_bucket(Bucket=bucket_name)
            print("✅ Success")
            
            # Test 2: get_bucket_location
            print(f"  Testing get_bucket_location... ", end="", flush=True)
            location_response = s3_client.get_bucket_location(Bucket=bucket_name)
            actual_region = location_response['LocationConstraint'] or 'us-east-1'
            print(f"✅ Success (actual region: {actual_region})")
            
            # Test 3: list_objects_v2 (s3:ListBucket)
            print(f"  Testing list_objects... ", end="", flush=True)
            list_response = s3_client.list_objects_v2(
                Bucket=bucket_name, 
                MaxKeys=1
            )
            object_count = list_response.get('KeyCount', 0)
            print(f"✅ Success ({object_count} objects visible)")
            
            print(f"✅ BUCKET FOUND AND ACCESSIBLE IN {region}!")
            return region
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            error_message = e.response['Error'].get('Message', '')
            
            if error_code == '403':
                print(f"🚫 Access denied")
                print(f"     Error: {error_message}")
            elif error_code == '404':
                print(f"❌ Not found")
            else:
                print(f"❌ Error: {error_code} - {error_message}")
        except Exception as e:
            print(f"❌ Exception: {e}")
    
    # Step 4: Detailed Permission Analysis
    print(f"\n4. PERMISSION ANALYSIS...")
    print("-" * 40)
    
    try:
        iam_client = boto3.client('iam')
        
        # Try to get current user info (if it's an IAM user)
        print("Checking IAM user policies... ", end="", flush=True)
        
        try:
            # Get user name from ARN
            user_arn = identity['Arn']
            if ':user/' in user_arn:
                user_name = user_arn.split('/')[-1]
                
                # Get attached policies
                attached_policies = iam_client.list_attached_user_policies(UserName=user_name)
                print(f"✅ Found {len(attached_policies['AttachedPolicies'])} attached policies")
                
                for policy in attached_policies['AttachedPolicies']:
                    print(f"     - {policy['PolicyName']} ({policy['PolicyArn']})")
                
                # Get inline policies
                inline_policies = iam_client.list_user_policies(UserName=user_name)
                if inline_policies['PolicyNames']:
                    print(f"✅ Found {len(inline_policies['PolicyNames'])} inline policies")
                    for policy_name in inline_policies['PolicyNames']:
                        print(f"     - {policy_name} (inline)")
                
            elif ':role/' in user_arn:
                print("✅ Using IAM role (cannot check policies directly)")
                
        except ClientError as e:
            print(f"❌ Cannot check policies: {e.response['Error']['Code']}")
            
    except Exception as e:
        print(f"❌ Error checking IAM: {e}")
    
    # Step 5: Recommendations
    print(f"\n5. RECOMMENDATIONS...")
    print("-" * 40)
    
    print("Based on the 403 errors, you need these permissions:")
    print(f"""
📋 Required IAM Policy for bucket '{bucket_name}':

{{
    "Version": "2012-10-17",
    "Statement": [
        {{
            "Effect": "Allow",
            "Action": [
                "s3:ListBucket",
                "s3:GetBucketLocation"
            ],
            "Resource": "arn:aws:s3:::{bucket_name}"
        }},
        {{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "s3:PutObject",
                "s3:DeleteObject"
            ],
            "Resource": "arn:aws:s3:::{bucket_name}/*"
        }}
    ]
}}
""")
    
    print("🔧 TROUBLESHOOTING STEPS:")
    print("1. Contact your AWS administrator")
    print("2. Ask them to attach the above policy to your user/role")
    print("3. Or ask them to add you to a group with S3 access")
    print("4. Verify you're using the correct AWS account")
    print("5. Check if the bucket exists in a different account")
    
    return None

def test_alternative_access_methods():
    """
    Try alternative ways to access the bucket
    """
    print(f"\n6. ALTERNATIVE ACCESS TESTS...")
    print("-" * 40)
    
    bucket_name = "hoda2-ibd-sample-cases-us-west-2"
    
    # Test with different credential sources
    print("Testing with different credential sources...")
    
    # Method 1: Try with explicit profile
    try:
        print("Testing with default profile... ", end="", flush=True)
        session = boto3.Session(profile_name='default')
        s3 = session.client('s3')
        s3.head_bucket(Bucket=bucket_name)
        print("✅ Success with default profile")
    except Exception as e:
        print(f"❌ Failed: {str(e)[:50]}")
    
    # Method 2: Try with environment variables
    try:
        print("Testing environment variables... ", end="", flush=True)
        import os
        if 'AWS_ACCESS_KEY_ID' in os.environ:
            print("✅ AWS_ACCESS_KEY_ID found in environment")
        else:
            print("❌ No AWS_ACCESS_KEY_ID in environment")
    except Exception as e:
        print(f"❌ Error: {e}")
    
    # Method 3: Check AWS CLI configuration
    try:
        print("Checking AWS CLI config... ", end="", flush=True)
        import subprocess
        result = subprocess.run(['aws', 'configure', 'list'], 
                              capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            print("✅ AWS CLI configured")
            print("     " + result.stdout.replace('\n', '\n     '))
        else:
            print("❌ AWS CLI not properly configured")
    except Exception as e:
        print(f"❌ Cannot check CLI: {str(e)[:30]}")

if __name__ == "__main__":
    try:
        print("Starting comprehensive AWS S3 permissions diagnostic...\n")
        
        # Run main diagnostic
        found_region = diagnose_aws_permissions()
        
        # Run alternative tests
        test_alternative_access_methods()
        
        print("\n" + "=" * 70)
        if found_region:
            print(f"✅ SUCCESS: Bucket accessible in region {found_region}")
        else:
            print("❌ DIAGNOSIS COMPLETE: Permission issues found")
            print("   Contact your AWS administrator with the above information")
        print("=" * 70)
        
    except KeyboardInterrupt:
        print("\n\nDiagnostic interrupted by user")
    except Exception as e:
        print(f"\nUnexpected error: {e}")
    
    input("\nPress Enter to exit...")