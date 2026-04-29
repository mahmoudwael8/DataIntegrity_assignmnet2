
MYSQL_HOST = "localhost"
MYSQL_USER = "root"
MYSQL_PASSWORD = ""
MYSQL_DB = "auth_system"




SECRET_KEY = "d9f8a3f1c7e9b2a6this"
import os
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
from datetime import timedelta
  
JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)


DEBUG = True