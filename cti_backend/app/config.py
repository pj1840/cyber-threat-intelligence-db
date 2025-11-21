import os
from dotenv import load_dotenv
load_dotenv()

DB_URL = os.getenv(
    "DB_URL",
    "mysql+pymysql://root:root@localhost:3306/CyberThreatIntelligenceDB"
)
