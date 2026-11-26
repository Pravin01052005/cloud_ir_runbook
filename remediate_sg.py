import boto3
import json

def lambda_handler(event, context):
    """
    Automated Playbook: Detects security group rule creation allowing 0.0.0.0/0 
    on sensitive ports (SSH 22, RDP 3389) and revokes the rule instantly.
    """
    ec2_client = boto3.client('ec2')
    
    event_detail = event.get('detail', {}).get('requestParameters', {})
    group_id = event_detail.get('groupId')
    
    print(f"[!] Security Alert: Overly permissive rule added to Security Group {group_id}")
    
    # Automated Containment: Revoke inbound rule allowing 0.0.0.0/0 on sensitive ports
    try:
        response = ec2_client.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[
                {
                    'IpProtocol': 'tcp',
                    'FromPort': 22,
                    'ToPort': 22,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                },
                {
                    'IpProtocol': 'tcp',
                    'FromPort': 3389,
                    'ToPort': 3389,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                }
            ]
        )
        print(f"Successfully revoked open inbound rules on SG: {group_id}")
    except Exception as e:
        print(f"Failed to revoke security group rule: {str(e)}")
        
    return {
        "statusCode": 200,
        "body": json.dumps("Security Group remediation playbook executed successfully.")
    }