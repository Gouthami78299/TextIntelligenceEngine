import pandas as pd
import random
from datetime import datetime, timedelta


rows = 5000   # change to 10000 / 20000 if needed


data = []

start_time = datetime(2026, 1, 1)


for i in range(rows):

    attack_type = random.choice([
        "Normal Activity",
        "Port Scan",
        "DDoS Attempt",
        "Brute Force Login",
        "Suspicious API Access",
        "Data Exfiltration Risk"
    ])


    if attack_type == "Port Scan":

        duration = random.randint(1, 4)
        src_bytes = random.randint(10, 300)
        dst_bytes = random.randint(5, 100)


    elif attack_type == "DDoS Attempt":

        duration = random.randint(50, 200)
        src_bytes = random.randint(20000, 80000)
        dst_bytes = random.randint(5000, 15000)


    elif attack_type == "Brute Force Login":

        duration = random.randint(1, 10)
        src_bytes = random.randint(20, 200)
        dst_bytes = random.randint(10, 100)


    elif attack_type == "Suspicious API Access":

        duration = random.randint(100, 300)
        src_bytes = random.randint(5000, 15000)
        dst_bytes = random.randint(15000, 40000)


    elif attack_type == "Data Exfiltration Risk":

        duration = random.randint(500, 1200)
        src_bytes = random.randint(30000, 90000)
        dst_bytes = random.randint(30000, 120000)


    else:

        duration = random.randint(5, 100)
        src_bytes = random.randint(500, 5000)
        dst_bytes = random.randint(200, 3000)


    timestamp = start_time + timedelta(seconds=i)

    ip_address = f"{random.randint(10,250)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"


    region = random.choice([
        "us-east-1",
        "eu-west-1",
        "ap-south-1",
        "ap-northeast-1"
    ])


    service = random.choice([
        "EC2",
        "S3",
        "Lambda",
        "API Gateway",
        "IAM"
    ])


    data.append([
        timestamp,
        ip_address,
        region,
        service,
        duration,
        src_bytes,
        dst_bytes,
        attack_type
    ])


df = pd.DataFrame(data, columns=[
    "timestamp",
    "ip_address",
    "region",
    "service",
    "duration",
    "src_bytes",
    "dst_bytes",
    "attack_type"
])


df.to_csv("dataset.csv", index=False)

print("Dataset generated successfully with", rows, "rows")