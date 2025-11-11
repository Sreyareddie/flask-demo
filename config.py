import os
print(os.environ.get("CLIENT_ID"))
print(os.environ.get("CLIENT_SECRET"))

print(os.environ.get("TENANT_ID"))

CLIENT_ID = os.environ.get("CLIENT_ID", "<your-client-id>")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "<your-client-secret>")
TENANT_ID = os.environ.get("TENANT_ID", "common")  
AUTHORITY = os.environ.get("AZURE_AUTHORITY",
                           f"https://login.microsoftonline.com/{TENANT_ID}")
REDIRECT_PATH = "/getAToken"  
SCOPE = ["User.Read"]  
SESSION_TYPE = "filesystem"  
