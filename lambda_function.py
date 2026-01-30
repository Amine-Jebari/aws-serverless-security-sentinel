import json
import boto3
import os

def lambda_handler(event, context):
    sns = boto3.client('sns')
    sns_topic_arn = os.environ['SNS_TOPIC_ARN']
       
    try:
        detail = event.get('detail', {})
        user_identity = detail.get('userIdentity', {})
        response_elements = detail.get('responseElements', {})
        

        if detail.get('eventSource') != 'signin.amazonaws.com':
            print("Ignored: Not a signin.amazonaws.com event.")
            return


        if detail.get('eventName') != 'ConsoleLogin':
            print("Ignored: Not a ConsoleLogin event.")
            return


        if user_identity.get('type') != 'Root':
            print(f"Ignored: User is {user_identity.get('type')}, not Root.")
            return

        if response_elements.get('ConsoleLogin') != 'Success':
            print("Ignored: Login was not successful.")
            return

    except Exception as e:
        print(f"Error parsing event: {str(e)}")
        return

    # --- ALERT GENERATION ---
    
    time = event.get('time', 'Unknown Time')
    source_ip = detail.get('sourceIPAddress', 'Unknown IP')
    region = event.get('region', 'Unknown Region')
    account_id = event.get('account', 'Unknown Account')
    
    message = (
        f"🚨 CRITICAL SECURITY ALERT: Root User Console Login 🚨\n\n"

        f"Time: {time}\n"
        f"IP Address: {source_ip}\n"
        f"Region: {region}\n"
        f"Account ID: {account_id}\n\n"
        f"Action Required: Verify this login immediately. If this was not you, rotate Root credentials."
    )
    
    try:
        sns.publish(
            TopicArn=sns_topic_arn,
            Message=message,
            Subject='URGENT: Root User Login Detected'
        )
        print("Alert sent successfully!")
        return {'statusCode': 200, 'body': json.dumps('Alert Sent')}
    except Exception as e:
        print(f"Error sending SNS: {str(e)}")
        return {'statusCode': 500, 'body': json.dumps('Error')}