# app.py
import os
import uuid
from flask import Flask, session, render_template, redirect, url_for, request
from flask_session import Session
import msal
import requests
from config import CLIENT_ID, CLIENT_SECRET, AUTHORITY, REDIRECT_PATH, SCOPE, SESSION_TYPE
from dotenv import load_dotenv
load_dotenv()
app = Flask(__name__)
app.config.from_object("config")
app.secret_key = os.environ.get("FLASK_SECRET_KEY", str(uuid.uuid4()))
print(os.environ.get("CLIENT_SECRET"))

app.config["SESSION_TYPE"] = SESSION_TYPE
Session(app)

def _build_msal_app(cache=None, authority=None):
    return msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=authority or AUTHORITY,
        client_credential=CLIENT_SECRET,
        token_cache=cache
    )

def _build_auth_url(authority=None, scopes=None, state=None):
    msal_app = _build_msal_app(authority=authority)
    return msal_app.get_authorization_request_url(
        scopes or [],
        state=state or str(uuid.uuid4()),
        redirect_uri=url_for("authorized", _external=True)
    )

def _get_token_from_cache(scope=None):
    token_cache = None
    if session.get("token_cache"):
        token_cache = msal.SerializableTokenCache()
        token_cache.deserialize(session["token_cache"])
    cca = _build_msal_app(cache=token_cache)
    accounts = cca.get_accounts()
    if accounts:
        result = cca.acquire_token_silent(scope, account=accounts[0])
        if token_cache and token_cache.has_state_changed:
            session["token_cache"] = token_cache.serialize()
        return result
    return None

@app.route("/")
def index():
    user = session.get("user")  # stored after login
    return render_template("home.html", user=user)

@app.route("/login")
def login():
    session["state"] = str(uuid.uuid4())
    auth_url = _build_auth_url(scopes=SCOPE, state=session["state"])
    return redirect(auth_url)

@app.route("/getAToken")  # must match REDIRECT_PATH
def authorized():
    if request.args.get('state') != session.get("state"):
        return "State mismatch. Possible CSRF or unauthorized request.", 400

    if "error" in request.args:
        return f"Error: {request.args.get('error')}: {request.args.get('error_description')}", 400

    code = request.args.get("code")
    if not code:
        return "Authorization code expected but not found.", 400

    token_cache = msal.SerializableTokenCache()
    cca = _build_msal_app(cache=token_cache)
    result = cca.acquire_token_by_authorization_code(
        code,
        scopes=SCOPE,
        redirect_uri=url_for("authorized", _external=True)
    )

    if "error" in result:
        return f"Could not acquire token: {result.get('error')}: {result.get('error_description')}", 400

    session["token_cache"] = token_cache.serialize()
    id_token_claims = result.get("id_token_claims")
    user = {
        "name": id_token_claims.get("name"),
        "preferred_username": id_token_claims.get("preferred_username"),
        "oid": id_token_claims.get("oid"),
        "id_token": result.get("id_token"),
        "access_token": result.get("access_token")
    }
    session["user"] = user

    graph_data = requests.get(
        "https://graph.microsoft.com/v1.0/me",
        headers={"Authorization": "Bearer " + result["access_token"]}
    ).json()
    session["user"].update(graph_data)

    return redirect(url_for("profile"))

@app.route("/profile")
def profile():
    user = session.get("user")
    if not user:
        return redirect(url_for("index"))
    token = _get_token_from_cache(scope=SCOPE)
    access_token = token.get("access_token") if token else user.get("access_token")
    try:
        resp = requests.get(
            "https://graph.microsoft.com/v1.0/me",
            headers={"Authorization": "Bearer " + access_token},
            timeout=10
        )
        if resp.ok:
            profile_json = resp.json()
        else:
            profile_json = {"error": f"Graph API returned {resp.status_code}"}
    except Exception as e:
        profile_json = {"error": str(e)}

    return render_template("profile.html", user=user, profile=profile_json)

@app.route("/logout")
def logout():
    session.clear()
    # end_session_endpoint for Azure AD (v2 endpoint)
    # When signing out of your web app, you should clear your application session and then redirect to:
    # https://login.microsoftonline.com/{tenant}/oauth2/v2.0/logout?post_logout_redirect_uri={your-url}
    logout_url = f"{AUTHORITY}/oauth2/v2.0/logout?post_logout_redirect_uri={url_for('index', _external=True)}"
    return redirect(logout_url)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
