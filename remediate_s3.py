import boto3
import json

def lambda_handler(event, context):
    """
    Automated Playbook: Detects public bucket policy changes or public ACL grants
    and immediately applies strict PublicAccessBlock.
    """
    s3_client = boto3.client('s3')
    sns_client = boto3.client('sns')
    
    # Extract bucket name from EventBridge / CloudTrail event payload
    bucket_name = event.get('detail', {}).get('requestParameters', {}).get('bucketName', 'default-bucket')
    
    print(f"[!] Security Alert: Public access configuration detected on bucket {bucket_name}")
    
    # 1. Containment Action: Apply Public Access Block
    response = s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )
    
    # 2. Notification Action: Publish alert to SOC SNS Topic
    sns_topic_arn = "arn:aws:sns:us-east-1:123456789012:CloudSecurity-IncidentAlerts-Topic"
    message = json.dumps({
        "Incident": "Public S3 Bucket Exposure",
        "Bucket": bucket_name,
        "ActionTaken": "Applied PutPublicAccessBlock automatically",
        "Status": "CONTAINED"
    })
    
    try:
        sns_client.publish(TopicArn=sns_topic_arn, Message=message, Subject="AUTOMATED REMEDIATION: S3 Public Exposure")
    except Exception as e:
        print(f"SNS publish failed: {str(e)}")
        
    return {
        "statusCode": 200,
        "body": json.dumps("S3 remediation playbook executed successfully.")
    }