import msal
import os
from dotenv import load_dotenv

load_dotenv()

def get_access_token(customer_tenant_id: str) -> str:
    """
    Gets OAuth2 access token from Azure AD.

    Uses YOUR platform's credentials (Client ID + Secret)
    but authenticates against the CUSTOMER's tenant
    using the Tenant ID they provided at login.

    Args:
        customer_tenant_id: The Tenant ID of the customer
                            whose MDCA data we want to read.
    Returns:
        Access token string for Graph API calls.
    """

    # Your platform's app credentials (from .env)
    client_id     = os.getenv("AZURE_CLIENT_ID")
    client_secret = os.getenv("AZURE_CLIENT_SECRET")

    # Customer's tenant — this is who we're reading data FOR
    authority = f"https://login.microsoftonline.com/{customer_tenant_id}"

    app = msal.ConfidentialClientApplication(
        client_id=client_id,
        client_credential=client_secret,
        authority=authority
    )

    result = app.acquire_token_for_client(
        scopes=["https://graph.microsoft.com/.default"]
    )

    if "access_token" in result:
        return result["access_token"]
    else:
        error = result.get("error_description", "Unknown auth error")
        raise Exception(f"Authentication failed: {error}")


def get_graph_headers(customer_tenant_id: str) -> dict:
    """
    Returns headers needed for every Graph API call.
    """
    token = get_access_token(customer_tenant_id)
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }
