# Option 1: Admin-only executable with user verification
import boto3
import json
import yaml
import hashlib
import os
import sys
import getpass
from typing import List, Dict
from botocore.exceptions import ClientError

class AdminCaseDistributor:
    def __init__(self, bucket_name: str, admin_users: List[str], users_directory: str = 'ibd_root/', cases_directory: str = 'ibd_cases/'):
        """
        Initialize the Admin-only S3 Case Distributor
        
        Args:
            bucket_name: Name of the S3 bucket
            admin_users: List of authorized administrator usernames
            users_directory: Directory path where user hashes are stored
            cases_directory: Directory path where case folders are stored
        """
        # CRITICAL: Disable EC2 metadata to force personal credentials
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        
        self.bucket_name = bucket_name
        self.admin_users = admin_users
        self.users_directory = users_directory.rstrip('/') + '/'
        self.cases_directory = cases_directory.rstrip('/') + '/'
        self.s3_client = None
        
    def verify_admin_access(self) -> bool:
        """
        Verify if current user is authorized administrator
        
        Returns:
            Boolean indicating if user is authorized
        """
        try:
            # Method 1: Check Windows username (AppStream context)
            current_user = os.environ.get('USERNAME', '').lower()
            
            # Method 2: Check AppStream user (if available)
            appstream_user = os.environ.get('APPSTREAM_USER', '').lower()
            
            # Method 3: Manual verification
            if not current_user and not appstream_user:
                entered_user = input("Enter your administrator username: ").lower()
                current_user = entered_user
            
            user_to_check = appstream_user or current_user
            
            if user_to_check in [admin.lower() for admin in self.admin_users]:
                print(f"✓ Admin access verified for user: {user_to_check}")
                return True
            else:
                print(f"✗ Access denied. User '{user_to_check}' is not authorized.")
                print("Contact your system administrator for access.")
                return False
                
        except Exception as e:
            print(f"Error during admin verification: {e}")
            return False
    
    def check_distribution_status(self) -> Dict:
        """
        Check if distribution has already been run
        
        Returns:
            Dictionary with status information
        """
        try:
            # Check for a status file that tracks distribution runs
            status_key = "admin/distribution_status.json"
            
            try:
                response = self.s3_client.get_object(Bucket=self.bucket_name, Key=status_key)
                status_data = json.loads(response['Body'].read().decode('utf-8'))
                return status_data
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchKey':
                    return {"status": "not_run", "last_run": None, "total_distributions": 0}
                raise
                
        except Exception as e:
            print(f"Error checking distribution status: {e}")
            return {"status": "unknown", "error": str(e)}
    
    def update_distribution_status(self, distribution_summary: Dict) -> bool:
        """
        Update the distribution status after successful run
        
        Args:
            distribution_summary: Summary of the distribution run
            
        Returns:
            Boolean indicating success
        """
        try:
            from datetime import datetime
            
            status_data = {
                "status": "completed",
                "last_run": datetime.now().isoformat(),
                "last_run_by": os.environ.get('USERNAME', 'unknown'),
                "total_distributions": distribution_summary.get("successful_uploads", 0),
                "total_users": distribution_summary.get("total_users", 0),
                "total_cases": distribution_summary.get("total_cases", 0),
                "distribution_summary": distribution_summary
            }
            
            status_key = "admin/distribution_status.json"
            self.s3_client.put_object(
                Bucket=self.bucket_name,
                Key=status_key,
                Body=json.dumps(status_data, indent=2),
                ContentType='application/json'
            )
            
            return True
            
        except Exception as e:
            print(f"Error updating distribution status: {e}")
            return False
    
    def initialize_s3_client(self):
        """Initialize S3 client with automatic region detection using personal credentials"""
        try:
            # ENSURE we're using personal credentials, not instance role
            print("🔒 Using personal AWS credentials (EC2 metadata disabled)")
            
            # List of regions to try (based on bucket name, us-west-2 is most likely)
            regions_to_try = [
                'us-west-2',      # Most likely based on bucket name
                'us-east-1',      # Most common default
                'ca-west-1',      # Canada West (Calgary)
                'ca-central-1',   # Canada Central (Montreal)
                'us-west-1',      # US West (N. California)
                'us-east-2',      # US East (Ohio)
                'eu-west-1',      # Europe (Ireland)
            ]
            
            print("Searching for bucket across regions...")
            
            for region in regions_to_try:
                try:
                    print(f"  Testing {region}... ", end="", flush=True)
                    
                    # Create client for this region with personal credentials
                    test_client = boto3.client('s3', region_name=region)
                    
                    # Test bucket access
                    test_client.head_bucket(Bucket=self.bucket_name)
                    
                    # Success! Use this region
                    self.s3_client = test_client
                    print("✅ FOUND!")
                    print(f"✓ S3 connection established in region: {region}")
                    print(f"✓ Bucket '{self.bucket_name}' is accessible")
                    
                    # Set environment variable for consistency
                    os.environ['AWS_DEFAULT_REGION'] = region
                    
                    # Verify we're using personal credentials, not instance role
                    try:
                        sts_client = boto3.client('sts', region_name=region)
                        identity = sts_client.get_caller_identity()
                        if 'assumed-role/PhotonImageBuilderInstance' in identity['Arn']:
                            print("⚠️  WARNING: Still using instance role instead of personal credentials!")
                            print("   This may cause permission issues.")
                        else:
                            print(f"✓ Using personal credentials: {identity['Arn'].split('/')[-1]}")
                    except Exception:
                        pass  # Identity check is optional
                    
                    return
                    
                except ClientError as e:
                    error_code = e.response['Error']['Code']
                    if error_code == '404':
                        print("❌ Not found")
                        continue
                    elif error_code == '403':
                        print("🚫 Access denied")
                        continue
                    elif error_code == '400':
                        print("⚠️ Bad request")
                        continue
                    else:
                        print(f"❌ {error_code}")
                        continue
                except Exception as e:
                    print(f"❌ Error")
                    continue
            
            # If no region worked, show error
            raise Exception(f"Bucket '{self.bucket_name}' not accessible in any tested region")
            
        except Exception as e:
            print(f"\n✗ Could not connect to S3: {e}")
            print("\n🔧 Troubleshooting steps:")
            print("1. Ensure you have personal AWS credentials configured")
            print("2. Run: aws configure list")
            print("3. Verify bucket name is correct")
            print("4. Check AWS account and permissions")
            print("5. Try setting environment variables:")
            print("   set AWS_ACCESS_KEY_ID=your_key")
            print("   set AWS_SECRET_ACCESS_KEY=your_secret")
            raise
    
    def run_admin_distribution(self) -> Dict:
        """
        Main method for admin-controlled distribution
        
        Returns:
            Summary dictionary with results
        """
        print("=" * 50)
        print("   ADMIN CASE DISTRIBUTION TOOL")
        print("=" * 50)
        
        # Step 1: Verify admin access
        if not self.verify_admin_access():
            return {"error": "Access denied"}
        
        # Step 2: Initialize S3 connection
        try:
            self.initialize_s3_client()
        except Exception:
            return {"error": "Failed to connect to S3"}
        
        # Step 3: Check if distribution already exists
        status = self.check_distribution_status()
        
        if status.get("status") == "completed":
            print(f"\n⚠️  WARNING: Distribution already completed!")
            print(f"Last run: {status.get('last_run', 'Unknown')}")
            print(f"Total users: {status.get('total_users', 0)}")
            print(f"Total cases distributed: {status.get('total_cases', 0)}")
            
            confirm = input("\nDo you want to run distribution again? This will overwrite existing worklists (y/N): ")
            if confirm.lower() != 'y':
                print("Distribution cancelled.")
                return {"cancelled": True}
        
        # Step 4: Run the actual distribution
        print("\nStarting case distribution...")
        
        # Import and use the restricted permissions distributor
        distributor = RestrictedS3CaseDistributor(self.bucket_name, self.users_directory, self.cases_directory)
        
        # The restricted distributor handles its own S3 client initialization
        result = distributor.run_distribution()
        
        # Step 5: Update status tracking
        if not result.get("error"):
            self.update_distribution_status(result)
        
        print("\n" + "=" * 50)
        print("   DISTRIBUTION COMPLETED")
        print("=" * 50)
        
        return result


class RestrictedS3CaseDistributor:
    def __init__(self, bucket_name: str, users_directory: str = 'ibd_root/', cases_directory: str = 'ibd_cases/'):
        """
        Initialize S3 Case Distributor for restricted IAM permissions
        Works without s3:ListAllMyBuckets permission
        
        Args:
            bucket_name: Name of the S3 bucket
            users_directory: Directory path where user hashes are stored
            cases_directory: Directory path where case folders are stored
        """
        # CRITICAL: Disable EC2 metadata to force personal credentials
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        
        self.bucket_name = bucket_name
        self.users_directory = users_directory.rstrip('/') + '/'
        self.cases_directory = cases_directory.rstrip('/') + '/'
        
        # We'll determine the region dynamically instead of hardcoding
        self.s3_client = None
        
    def initialize_s3_client(self):
        """Initialize S3 client with region detection using personal credentials"""
        # Based on bucket name, try us-west-2 first
        regions_to_try = ['us-west-2', 'us-east-1', 'ca-west-1', 'ca-central-1']
        
        print("🔒 Using personal AWS credentials (EC2 metadata disabled)")
        
        for region in regions_to_try:
            try:
                test_client = boto3.client('s3', region_name=region)
                test_client.head_bucket(Bucket=self.bucket_name)
                
                self.s3_client = test_client
                print(f"✓ Connected to bucket in region: {region}")
                os.environ['AWS_DEFAULT_REGION'] = region
                return
                
            except ClientError as e:
                if e.response['Error']['Code'] not in ['404', '403']:
                    continue
            except Exception:
                continue
        
        # Default to us-west-2 if detection fails
        self.s3_client = boto3.client('s3', region_name='us-west-2')
        print("⚠️  Using default region us-west-2")
    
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
            elif error_code == '403':
                print(f"❌ Access denied to bucket '{self.bucket_name}'")
                print("   Make sure you're using personal AWS credentials with S3 access")
            else:
                print(f"❌ Error accessing bucket: {error_code}")
            return False
        except Exception as e:
            print(f"❌ Unexpected error: {e}")
            return False
    
    def get_user_hashes(self) -> List[str]:
        """
        Get list of user hash numbers from the users directory
        Uses list_objects_v2 with prefix instead of requiring full bucket listing
        
        Returns:
            List of user hash strings
        """
        try:
            print(f"Scanning users directory: {self.users_directory}")
            
            response = self.s3_client.list_objects_v2(
                Bucket=self.bucket_name,
                Prefix=self.users_directory,
                Delimiter='/'
            )
            
            user_hashes = []
            
            # Extract user hashes from CommonPrefixes (directories)
            if 'CommonPrefixes' in response:
                print(f"Found {len(response['CommonPrefixes'])} user directories")
                for prefix in response['CommonPrefixes']:
                    # Extract the user hash from the prefix path
                    user_hash = prefix['Prefix'].replace(self.users_directory, '').rstrip('/')
                    if user_hash:  # Ensure it's not empty
                        user_hashes.append(user_hash)
                        print(f"  - User: {user_hash}")
            
            # Also check for objects directly in the users directory (files named as hashes)
            if 'Contents' in response:
                for obj in response['Contents']:
                    # Extract filename from full path
                    filename = obj['Key'].replace(self.users_directory, '')
                    if filename and '/' not in filename:  # Direct file, not in subdirectory
                        user_hash = filename.split('.')[0]  # Remove extension if any
                        if user_hash not in user_hashes:  # Avoid duplicates
                            user_hashes.append(user_hash)
                            print(f"  - User (file): {user_hash}")

            user_hashes = sorted(list(set(user_hashes)))
            print(f"Found {len(user_hashes)} hex folders")
            
            # Build user mapping dictionary
            self.readable_names = {}
            for hex_folder in user_hashes:
                try:
                    mapping_key = f"{self.users_directory}{hex_folder}/user_mapping.yaml"
                    response = self.s3_client.get_object(Bucket=self.bucket_name, Key=mapping_key)
                    mapping_data = yaml.safe_load(response['Body'].read().decode('utf-8'))
                    
                    if mapping_data and 'user_hash' in mapping_data and 'username' in mapping_data:
                        self.readable_names[mapping_data['user_hash']] = mapping_data['username']
                except:
                    continue  # Skip folders without valid mapping files
            
            print(f"Built mapping dictionary with {len(self.readable_names)} entries")
            
            return sorted(list(set(user_hashes)))  # Remove duplicates and sort
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            print(f"Error accessing users directory: {error_code}")
            if error_code == 'AccessDenied':
                print("Solution: Contact your AWS administrator to add these permissions:")
                print("- s3:ListBucket for the users/ prefix")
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
                print("- s3:ListBucket for the ibd_cases/ prefix")
            return []
    

    
    def distribute_cases(self, users: List[str], cases: List[str]) -> Dict[str, List[str]]:
        """
        Distribute cases among users without overlapping
        
        Args:
            users: List of user hash strings
            cases: List of case folder names
            
        Returns:
            Dictionary mapping user hashes to their assigned cases
        """
        if not users or not cases:
            return {}
        
        n = len(cases) // len(users)  # Cases per user
        distribution = {}
        case_index = 0
        
        print(f"\nDistributing {len(cases)} cases among {len(users)} users")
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
            print(f"User {user}: {len(user_cases)} cases")
        
        return distribution
    
    def create_worklist_yaml(self, user_hash: str, cases: List[str]) -> Dict:
        """
        Create the worklist YAML structure
        
        Args:
            user_hash: User hash string
            cases: List of case numbers assigned to the user
            
        Returns:
            Dictionary representing the YAML structure
        """
        from datetime import datetime
        
        return {
            "user": user_hash,
            "readable_username": self.get_username_by_hash(user_hash),
            "case_numbers": cases,
            "total_cases": len(cases),
            "generated_timestamp": datetime.now().isoformat(),
            "region": os.environ.get('AWS_DEFAULT_REGION', 'us-west-2'),
            "bucket": self.bucket_name
        }
    
    def save_worklist_to_s3(self, user_hash: str, worklist_data: Dict) -> bool:
        """
        Save worklist YAML to S3 under user's directory
        
        Args:
            user_hash: User hash string
            worklist_data: Dictionary containing worklist data
            
        Returns:
            Boolean indicating success
        """
        try:
            readable_name = self.get_username_by_hash(user_hash)
            # CHANGED: Use the readable name directly instead of hardcoded text
            filename = f"worklist.{readable_name}.yaml"
            s3_key = f"{self.users_directory}{user_hash}/{filename}"
            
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
            
            print(f"✓ Saved worklist for user {user_hash} as {filename}")
            return True
            
        except ClientError as e:
            error_code = e.response['Error']['Code']
            print(f"❌ Error saving worklist for user {user_hash}: {error_code}")
            
            if error_code == 'AccessDenied':
                print("Solution: Contact your AWS administrator to add these permissions:")
                print("- s3:PutObject for the users/ prefix")
            return False
    
    def run_distribution(self) -> Dict:
        """
        Main method to run the entire distribution process
        
        Returns:
            Summary dictionary with results
        """
        print("=" * 60)
        print("   S3 CASE DISTRIBUTION (Using Personal Credentials)")
        print("=" * 60)
        print(f"Target bucket: {self.bucket_name}")
        print("")
        
        # Initialize S3 client
        if not self.s3_client:
            self.initialize_s3_client()
        
        # Test bucket access first
        if not self.test_bucket_access():
            return {"error": "Cannot access S3 bucket"}
        
        # Get users and cases
        print("\n" + "-" * 40)
        print("Step 1: Scanning for users...")
        users = self.get_user_hashes()
        
        print("\n" + "-" * 40)
        print("Step 2: Scanning for cases...")
        cases = self.get_case_folders()
        
        print(f"\nFound {len(users)} users and {len(cases)} cases")
        
        if not users:
            print("❌ No users found!")
            return {"error": "No users found"}
        
        if not cases:
            print("❌ No cases found!")
            return {"error": "No cases found"}
        
        # Distribute cases
        print("\n" + "-" * 40)
        print("Step 3: Distributing cases...")
        distribution = self.distribute_cases(users, cases)
        
        # Create and save worklists
        print("\n" + "-" * 40)
        print("Step 4: Creating worklist files...")
        success_count = 0
        failed_users = []
        
        for user_hash, user_cases in distribution.items():
            worklist_data = self.create_worklist_yaml(user_hash, user_cases)
            if self.save_worklist_to_s3(user_hash, worklist_data):
                success_count += 1
            else:
                failed_users.append(user_hash)
        
        summary = {
            "total_users": len(users),
            "total_cases": len(cases),
            "cases_per_user": len(cases) // len(users) if users else 0,
            "successful_uploads": success_count,
            "failed_uploads": len(failed_users),
            "failed_users": failed_users,
            "distribution": distribution,
            "region": os.environ.get('AWS_DEFAULT_REGION', 'us-west-2')
        }
        
        print("\n" + "=" * 60)
        print("   DISTRIBUTION SUMMARY")
        print("=" * 60)
        print(f"✓ Total users: {summary['total_users']}")
        print(f"✓ Total cases: {summary['total_cases']}")
        print(f"✓ Successful worklists: {summary['successful_uploads']}")
        
        if failed_users:
            print(f"❌ Failed worklists: {len(failed_users)}")
            print("Failed users:", ", ".join(failed_users))
        
        return summary


# Configuration and execution guard
if __name__ == "__main__":
    # CONFIGURATION - UPDATE THESE VALUES FOR YOUR BUCKET
    BUCKET_NAME = "hoda2-ibd-sample-cases-us-west-2"  # Updated to match your working bucket
    
    # List of authorized administrator usernames (case-insensitive)
    AUTHORIZED_ADMINS = [
        "admin",           # Replace with your actual admin username
        "administrator",   # Add other admin usernames as needed
        "imagebuilderadmin",  # Add ImageBuilderAdmin since that's your current user
        "Hoda_Ebrahimi"    # Add your specific username
    ]
    
    USERS_DIR = "ibd_root/"
    CASES_DIR = "ibd_cases/"
    
    # Create and run admin distributor
    admin_dist = AdminCaseDistributor(
        bucket_name=BUCKET_NAME,
        admin_users=AUTHORIZED_ADMINS,
        users_directory=USERS_DIR,
        cases_directory=CASES_DIR
    )
    
    try:
        result = admin_dist.run_admin_distribution()
        
        if result.get("error"):
            print(f"\n❌ Error: {result['error']}")
            sys.exit(1)
        elif result.get("cancelled"):
            print("\n✓ Operation cancelled by user")
            sys.exit(0)
        else:
            print(f"\n✅ Successfully distributed cases to {result.get('successful_uploads', 0)} users")
            
    except KeyboardInterrupt:
        print("\n\n⚠️  Operation interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)
    
    # Pause to show results before closing (useful in AppStream)
    input("\nPress Enter to exit...")