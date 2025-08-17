import boto3
import yaml
import hashlib
import os
import re
from typing import List, Dict
from botocore.exceptions import ClientError

class RestrictedS3CaseDistributor:
    def __init__(self, bucket_name: str, users_directory: str = 'ibd_root/', cases_directory: str = 'ibd_cases/'):
        """
        Initialize S3 Case Distributor for restricted IAM permissions
        Works with hex-formatted usernames only
        
        Args:
            bucket_name: Name of the S3 bucket
            users_directory: Directory path where user hex folders are stored
            cases_directory: Directory path where case folders are stored
        """
        # CRITICAL: Disable EC2 metadata to force personal credentials
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        
        self.bucket_name = bucket_name
        self.users_directory = users_directory.rstrip('/') + '/'
        self.cases_directory = cases_directory.rstrip('/') + '/'
        
        # We'll determine the region dynamically based on bucket access
        self.s3_client = None
        self.detected_region = None

    def hash_to_readable_name(self, hash_string: str) -> str:
        """
        Convert hex hash to readable characters
        
        Args:
            hash_string: The hex user hash string
            
        Returns:
            Readable character string
        """
        # Simple approach: take first 12 characters and ensure they're alphanumeric
        readable = ''.join(c for c in hash_string[:12] if c.isalnum())
        
        # If not enough characters, pad with hash of the original
        if len(readable) < 6:
            import hashlib
            hash_obj = hashlib.md5(hash_string.encode())
            hex_hash = hash_obj.hexdigest()
            readable = ''.join(c for c in hex_hash if c.isalnum())[:8]
        
        return readable[:8]  # Limit to 8 characters
        
    def is_valid_hex_format(self, folder_name: str) -> bool:
        """
        Check if folder name is in valid hex format
        
        Args:
            folder_name: The folder name to validate
            
        Returns:
            Boolean indicating if it's valid hex format
        """
        # Check if it's a valid hex string (only contains 0-9, a-f, A-F)
        hex_pattern = re.compile(r'^[0-9a-fA-F]+$')
        
        # Must be hex format and reasonable length (typically 32, 40, or 64 chars for common hashes)
        if hex_pattern.match(folder_name) and len(folder_name) >= 8:
            return True
        return False
        
    def initialize_s3_client(self):
        """Initialize S3 client with region detection using personal credentials"""
        # Based on bucket name patterns, determine likely regions
        if 'us-west-2' in self.bucket_name:
            regions_to_try = ['us-west-2', 'us-east-1', 'us-west-1', 'us-east-2']
        elif 'ca-west' in self.bucket_name:
            regions_to_try = ['ca-west-1', 'ca-central-1', 'us-west-2', 'us-east-1']
        else:
            regions_to_try = ['us-west-2', 'us-east-1', 'ca-west-1', 'ca-central-1']
        
        print("🔒 Using personal AWS credentials (EC2 metadata disabled)")
        print("Detecting bucket region...")
        
        for region in regions_to_try:
            try:
                print(f"  Testing {region}... ", end="", flush=True)
                test_client = boto3.client('s3', region_name=region)
                test_client.head_bucket(Bucket=self.bucket_name)
                
                self.s3_client = test_client
                self.detected_region = region
                print("✅ FOUND!")
                print(f"✓ Connected to bucket '{self.bucket_name}' in region: {region}")
                
                # Set environment variable for consistency
                os.environ['AWS_DEFAULT_REGION'] = region
                
                # Verify we're using personal credentials
                try:
                    sts_client = boto3.client('sts', region_name=region)
                    identity = sts_client.get_caller_identity()
                    if 'assumed-role/PhotonImageBuilderInstance' in identity['Arn']:
                        print("⚠️  WARNING: Still using instance role instead of personal credentials!")
                        print("   You may encounter permission issues.")
                    else:
                        user_name = identity['Arn'].split('/')[-1] if '/' in identity['Arn'] else 'Personal User'
                        print(f"✓ Using personal credentials: {user_name}")
                except Exception:
                    pass  # Identity check is optional
                
                return
                
            except ClientError as e:
                error_code = e.response['Error']['Code']
                if error_code == '404':
                    print("❌ Not found")
                elif error_code == '403':
                    print("🚫 Access denied")
                else:
                    print(f"❌ {error_code}")
                continue
            except Exception:
                print("❌ Error")
                continue
        
        # If region detection fails, default to us-west-2 and hope for the best
        print("⚠️  Region detection failed, defaulting to us-west-2")
        self.s3_client = boto3.client('s3', region_name='us-west-2')
        self.detected_region = 'us-west-2'
        os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'
    
    def test_bucket_access(self) -> bool:
        """
        Test if we can access the specific bucket without listing all buckets
        
        Returns:
            Boolean indicating if bucket is accessible
        """
        try:
            if not self.s3_client:
                self.initialize_s3_client()
                
            # Use head_bucket instead of list_buckets to avoid permission issues
            self.s3_client.head_bucket(Bucket=self.bucket_name)
            print(f"✓ Bucket '{self.bucket_name}' is accessible")
            return True
        except ClientError as e:
            error_code = e.response['Error']['Code']
            if error_code == '404':
                print(f"❌ Bucket '{self.bucket_name}' not found")
                print("   Check if the bucket name is correct")
            elif error_code == '403':
                print(f"❌ Access denied to bucket '{self.bucket_name}'")
                print("   Make sure you're using personal AWS credentials with S3 access")
                print("   Try running: aws s3 ls s3://" + self.bucket_name)
            else:
                print(f"❌ Error accessing bucket: {error_code}")
            return False
        except Exception as e:
            print(f"❌ Unexpected error: {e}")
            return False
    
    def get_hex_user_folders(self) -> List[str]:
        """Get hex user folders and build user mapping dictionary"""
        try:
            print(f"Scanning users directory: {self.users_directory}")
            
            response = self.s3_client.list_objects_v2(
                Bucket=self.bucket_name,
                Prefix=self.users_directory,
                Delimiter='/'
            )
            
            hex_users = []
            
            # Extract hex folders from directories
            if 'CommonPrefixes' in response:
                for prefix in response['CommonPrefixes']:
                    folder_name = prefix['Prefix'].replace(self.users_directory, '').rstrip('/')
                    if folder_name and self.is_valid_hex_format(folder_name):
                        hex_users.append(folder_name)
            
            # Extract hex folders from files
            if 'Contents' in response:
                for obj in response['Contents']:
                    filename = obj['Key'].replace(self.users_directory, '')
                    if filename and '/' not in filename:
                        folder_name = filename.split('.')[0]
                        if self.is_valid_hex_format(folder_name) and folder_name not in hex_users:
                            hex_users.append(folder_name)
            
            hex_users = sorted(list(set(hex_users)))
            print(f"Found {len(hex_users)} hex folders")
            
            # Build user mapping dictionary
            self.readable_names = {}
            for hex_folder in hex_users:
                try:
                    mapping_key = f"{self.users_directory}{hex_folder}/user_mapping.yaml"
                    response = self.s3_client.get_object(Bucket=self.bucket_name, Key=mapping_key)
                    mapping_data = yaml.safe_load(response['Body'].read().decode('utf-8'))
                    
                    if mapping_data and 'user_hash' in mapping_data and 'username' in mapping_data:
                        self.readable_names[mapping_data['user_hash']] = mapping_data['username']
                except:
                    continue  # Skip folders without valid mapping files
            
            print(f"Built mapping dictionary with {len(self.readable_names)} entries")
            return hex_users
            
        except ClientError as e:
            print(f"Error: {e.response['Error']['Code']}")
            return []

    def get_username_by_hash(self, user_hash: str) -> str:
        """Get username for user hash, fallback to hash if not found"""
        return getattr(self, 'readable_names', {}).get(user_hash, user_hash)
    
    def get_case_folders(self) -> List[str]:
        """
        Get list of case folder names from the ibd_cases directory
        Uses list_objects_v2 with prefix instead of requiring full bucket listing
        
        Returns:
            List of case folder names
        """
        try:
            print(f"Scanning cases directory: {self.cases_directory}")
            
            response = self.s3_client.list_objects_v2(
                Bucket=self.bucket_name,
                Prefix=self.cases_directory,
                Delimiter='/'
            )
            
            case_folders = []
            
            if 'CommonPrefixes' in response:
                print(f"Found {len(response['CommonPrefixes'])} case directories")
                for prefix in response['CommonPrefixes']:
                    # Extract the case folder name from the prefix path
                    case_name = prefix['Prefix'].replace(self.cases_directory, '').rstrip('/')
                    if case_name:  # Ensure it's not empty
                        case_folders.append(case_name)
                        print(f"  - Case: {case_name}")
            
            return sorted(case_folders)
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            print(f"Error accessing cases directory: {error_code}")
            if error_code == 'AccessDenied':
                print("Solution: Contact your AWS administrator to add these permissions:")
                print(f"- s3:ListBucket for arn:aws:s3:::{self.bucket_name}")
                print(f"- With condition for prefix: {self.cases_directory}")
            elif error_code == 'NoSuchBucket':
                print("The bucket does not exist or is in a different region")
            return []
    
    def distribute_cases(self, users: List[str], cases: List[str]) -> Dict[str, List[str]]:
        """
        Distribute cases among hex users without overlapping
        
        Args:
            users: List of hex user folder names
            cases: List of case folder names
            
        Returns:
            Dictionary mapping hex user names to their assigned cases
        """
        if not users or not cases:
            return {}
        
        n = len(cases) // len(users)  # Cases per user
        distribution = {}
        case_index = 0
        
        print(f"\nDistributing {len(cases)} cases among {len(users)} hex users")
        print(f"Cases per user: {n} (+ remainder for first few users)")
        
        for i, user in enumerate(users):
            user_cases = []
            
            # Assign n cases to current user
            for _ in range(n):
                if case_index < len(cases):
                    user_cases.append(cases[case_index])
                    case_index += 1
            
            # Distribute remaining cases to first few users
            if i < len(cases) % len(users):
                if case_index < len(cases):
                    user_cases.append(cases[case_index])
                    case_index += 1
            
            distribution[user] = user_cases
            print(f"Hex User {user}: {len(user_cases)} cases")
        
        return distribution
    
    def create_worklist_yaml(self, hex_user: str, cases: List[str]) -> Dict:
        """
        Create the worklist YAML structure for hex user
        
        Args:
            hex_user: Hex-formatted user folder name
            cases: List of case numbers assigned to the user
            
        Returns:
            Dictionary representing the YAML structure
        """
        from datetime import datetime
        
        return {
            "user": hex_user,  # Keep the actual hex name
            "case_numbers": cases,
            "total_cases": len(cases),
            "generated_timestamp": datetime.now().isoformat(),
            "region": self.detected_region or os.environ.get('AWS_DEFAULT_REGION', 'us-west-2'),
            "bucket": self.bucket_name
        }
    
    def save_worklist_to_s3(self, hex_user: str, worklist_data: Dict) -> bool:
        """
        Save worklist YAML to S3 under user's hex directory with readable name in filename
        
        Args:
            hex_user: Hex-formatted user folder name
            worklist_data: Dictionary containing worklist data
            
        Returns:
            Boolean indicating success
        """
        try:
            # CHANGED: Convert hex to readable name for filename
            readable_name = self.get_username_by_hash(hex_user)
            filename = f"worklist.{readable_name}.yaml"
            s3_key = f"{self.users_directory}{hex_user}/{filename}"
            
            # Convert to YAML format with proper formatting
            yaml_content = yaml.dump(worklist_data, 
                                default_flow_style=False,
                                allow_unicode=True,
                                indent=2,
                                sort_keys=False)
            
            self.s3_client.put_object(
                Bucket=self.bucket_name,
                Key=s3_key,
                Body=yaml_content,
                ContentType='application/x-yaml'
            )
            
            print(f"✓ Saved worklist for hex user {hex_user} as {filename}")
            return True
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            print(f"❌ Error saving worklist for hex user {hex_user}: {error_code}")
            
            if error_code == 'AccessDenied':
                print("Solution: Contact your AWS administrator to add these permissions:")
                print(f"- s3:PutObject for arn:aws:s3:::{self.bucket_name}/*")
                print(f"- With condition for prefix: {self.users_directory}")
            return False
    
    def run_distribution(self) -> Dict:
        """
        Main method to run the entire distribution process for hex users only
        
        Returns:
            Summary dictionary with results
        """
        print("=" * 60)
        print("   S3 CASE DISTRIBUTION (Hex Users Only)")
        print("=" * 60)
        print(f"Target bucket: {self.bucket_name}")
        print("Only processing folders with hex-format names")
        print("")
        
        # Initialize S3 client with region detection
        if not self.s3_client:
            self.initialize_s3_client()
        
        # Test bucket access first
        if not self.test_bucket_access():
            return {"error": "Cannot access S3 bucket"}
        
        # Get hex users and cases
        print("\n" + "-" * 40)
        print("Step 1: Scanning for hex-formatted user folders...")
        hex_users = self.get_hex_user_folders()
        
        print("\n" + "-" * 40)
        print("Step 2: Scanning for cases...")
        cases = self.get_case_folders()
        
        print(f"\nFound {len(hex_users)} hex users and {len(cases)} cases")
        
        if not hex_users:
            print("❌ No hex-formatted user folders found!")
            print(f"   Check if the users directory '{self.users_directory}' exists")
            print(f"   and contains folders with hex names (e.g., a1b2c3d4e5f6...)")
            return {"error": "No hex users found"}
        
        if not cases:
            print("❌ No cases found!")
            print(f"   Check if the cases directory '{self.cases_directory}' exists")
            print(f"   and contains case subdirectories")
            return {"error": "No cases found"}
        
        # Distribute cases
        print("\n" + "-" * 40)
        print("Step 3: Distributing cases to hex users...")
        distribution = self.distribute_cases(hex_users, cases)
        
        # Create and save worklists
        print("\n" + "-" * 40)
        print("Step 4: Creating worklist files with hex names...")
        success_count = 0
        failed_users = []
        
        for hex_user, user_cases in distribution.items():
            worklist_data = self.create_worklist_yaml(hex_user, user_cases)
            if self.save_worklist_to_s3(hex_user, worklist_data):
                success_count += 1
            else:
                failed_users.append(hex_user)
        
        summary = {
            "total_hex_users": len(hex_users),
            "total_cases": len(cases),
            "cases_per_user": len(cases) // len(hex_users) if hex_users else 0,
            "successful_uploads": success_count,
            "failed_uploads": len(failed_users),
            "failed_users": failed_users,
            "distribution": distribution,
            "region": self.detected_region or 'unknown'
        }
        
        print("\n" + "=" * 60)
        print("   DISTRIBUTION SUMMARY")
        print("=" * 60)
        print(f"✓ Total hex users: {summary['total_hex_users']}")
        print(f"✓ Total cases: {summary['total_cases']}")
        print(f"✓ Successful worklists: {summary['successful_uploads']}")
        print(f"✓ Region used: {summary['region']}")
        
        if failed_users:
            print(f"❌ Failed worklists: {len(failed_users)}")
            print("Failed hex users:", ", ".join(failed_users[:5]))  # Show first 5
            if len(failed_users) > 5:
                print(f"... and {len(failed_users) - 5} more")
        
        return summary


# Usage for hex-formatted usernames
if __name__ == "__main__":
    # Configuration - Update this to match your bucket
    BUCKET_NAME = "hoda2-ibd-sample-cases-us-west-2"  # Updated to your working bucket
    USERS_DIR = "ibd_root/"
    CASES_DIR = "ibd_cases/"
    
    print("Initializing S3 Case Distributor for hex users...")
    print("🔒 EC2 instance metadata disabled - using personal AWS credentials")
    print("📁 Only processing folders with hex-format names")
    
    # Initialize with hex user handling
    distributor = RestrictedS3CaseDistributor(BUCKET_NAME, USERS_DIR, CASES_DIR)
    
    try:
        # Run the distribution
        result = distributor.run_distribution()
        
        if result.get("error"):
            print(f"\n❌ Distribution failed: {result['error']}")
            print("\nTroubleshooting steps:")
            print("1. Ensure you have personal AWS credentials configured")
            print("2. Test with: aws s3 ls s3://" + BUCKET_NAME)
            print("3. Check if bucket name is correct")
            print("4. Verify user folders are in hex format (e.g., a1b2c3d4...)")
            print("5. Verify you have the required permissions")
        else:
            print(f"\n✅ Distribution completed successfully!")
            print(f"   Worklists created for {result['successful_uploads']} hex users")
            print(f"   Files saved with format: worklist.{'{readable_name}'}.yaml")
            
    except KeyboardInterrupt:
        print("\n\n⚠️  Distribution interrupted by user")
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        print("\nIf you're getting permission errors:")
        print("1. Make sure you're using personal AWS credentials")
        print("2. Contact your AWS administrator for required S3 permissions")
        print("3. Check if the bucket exists and is in the correct region")
    
    # Pause to show results
    input("\nPress Enter to exit...")