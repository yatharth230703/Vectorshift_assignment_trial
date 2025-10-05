# hubspot.py

import json
import secrets
import urllib.parse
import base64
import os
import requests
import httpx
import asyncio
import logging

from fastapi import Request, HTTPException
from fastapi.responses import HTMLResponse
from dotenv import load_dotenv

from integrations.integration_item import IntegrationItem
from redis_client import add_key_value_redis, get_value_redis, delete_key_redis

# Configure logging
logging.basicConfig(level=logging.INFO)

load_dotenv()

CLIENT_ID = os.getenv("HUBSPOT_CLIENT_ID")
CLIENT_SECRET = os.getenv("HUBSPOT_CLIENT_SECRET")
REDIRECT_URI = "http://localhost:8000/integrations/hubspot/oauth2callback"

# ✅ scopes must match what’s in your app-hsmeta.json
SCOPES = "crm.objects.contacts.read crm.objects.contacts.write oauth"

# ------------------ AUTHORIZATION ------------------

async def authorize_hubspot(user_id, org_id):
    state_data = {
        "state": secrets.token_urlsafe(32),
        "user_id": user_id,
        "org_id": org_id,
    }
    state_json = json.dumps(state_data)
    print(f"[HubSpot] Generated state JSON: {state_json}")
    await add_key_value_redis(f"hubspot_state:{org_id}:{user_id}", state_json, expire=600)

    encoded_state = base64.urlsafe_b64encode(state_json.encode('utf-8')).decode('utf-8')
    print(f"[HubSpot] Encoded state: {encoded_state}")
    encoded_redirect = urllib.parse.quote(REDIRECT_URI, safe="")

    auth_url = (
        f"https://app.hubspot.com/oauth/authorize"
        f"?client_id={CLIENT_ID}"
        f"&scope={urllib.parse.quote(SCOPES)}"
        f"&redirect_uri={encoded_redirect}"
        f"&state={encoded_state}"
    )

    print(f"[HubSpot] Generated authorization URL: {auth_url}")  # ✅ Debug logging
    return auth_url

# ------------------ OAUTH CALLBACK ------------------

async def oauth2callback_hubspot(request: Request):
    if request.query_params.get("error"):
        raise HTTPException(status_code=400, detail=request.query_params.get("error"))

    code = request.query_params.get("code")
    state = request.query_params.get("state")

    try:
        # Debug: Print the raw state parameter
        print(f"[HubSpot] Raw state parameter: {state}")
        
        if not state:
            raise HTTPException(status_code=400, detail="Missing state parameter")
            
        # Use base64 decoding like Airtable
        state_data = json.loads(base64.urlsafe_b64decode(state).decode('utf-8'))
        print(f"[HubSpot] Decoded state data: {state_data}")
        
    except json.JSONDecodeError as e:
        print(f"[HubSpot] JSON parsing error: {e}")
        print(f"[HubSpot] Raw state: {repr(state)}")
        raise HTTPException(status_code=400, detail=f"Invalid state JSON: {e}")
    except Exception as e:
        print(f"[HubSpot] State parsing error: {e}")
        print(f"[HubSpot] Raw state: {repr(state)}")
        raise HTTPException(status_code=400, detail=f"Invalid state: {e}")

    user_id = state_data.get("user_id")
    org_id = state_data.get("org_id")

    async with httpx.AsyncClient() as client:
        token_resp, _ = await asyncio.gather(
            client.post(
                "https://api.hubapi.com/oauth/v1/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": CLIENT_ID,
                    "client_secret": CLIENT_SECRET,
                    "redirect_uri": REDIRECT_URI,
                    "code": code,
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            ),
            delete_key_redis(f"hubspot_state:{org_id}:{user_id}"),
        )

    if token_resp.status_code != 200:
        print(f"[HubSpot] Token exchange failed: {token_resp.text}")  # ✅ Debug logging
        raise HTTPException(status_code=400, detail="Failed to exchange token with HubSpot")

    creds = token_resp.json()
    await add_key_value_redis(
        f"hubspot_credentials:{org_id}:{user_id}", json.dumps(creds), expire=3600
    )

    print(f"[HubSpot] Successfully obtained access token for user {user_id}, org {org_id}")  # ✅ Debug logging
    return HTMLResponse(content="<html><script>window.close();</script></html>")

# ------------------ CREDENTIALS ------------------

async def get_hubspot_credentials(user_id, org_id):
    credentials = await get_value_redis(f"hubspot_credentials:{org_id}:{user_id}")
    if not credentials:
        raise HTTPException(status_code=400, detail="No credentials found.")
    return json.loads(credentials)

# ------------------ ITEMS ------------------

async def create_integration_item_metadata_object(response_json) -> IntegrationItem:
    return IntegrationItem(
        id=response_json["id"],
        type="contact",
        name=f'{response_json["properties"].get("firstname", "")} {response_json["properties"].get("lastname", "")}'.strip(),
        creation_time=response_json.get("createdAt"),
        last_modified_time=response_json.get("updatedAt"),
        parent_id=None,
    )

async def get_items_hubspot(credentials) -> list[IntegrationItem]:
    access_token = credentials["access_token"]
    url = "https://api.hubapi.com/crm/v3/objects/contacts"

    resp = requests.get(url, headers={"Authorization": f"Bearer {access_token}"})

    if resp.status_code != 200:
        print(f"[HubSpot] Failed to fetch contacts: {resp.text}")  # ✅ Debug logging
        raise HTTPException(status_code=400, detail="Failed to fetch HubSpot contacts")

    items = []
    for contact in resp.json().get("results", []):
        items.append(await create_integration_item_metadata_object(contact))

    print(f"[HubSpot] Retrieved {len(items)} contacts")  # ✅ Debug logging
    return items