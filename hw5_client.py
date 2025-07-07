from flask import Flask, jsonify, Response
import requests
import base64
################ SERVER IMPORT PART ################
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime, timedelta
################ CRYPTO IMPORT PART ################
import json
import os
import uuid
import logging as log
################ GENERAL IMPORT PART ################
import random
import string
import sys
import debugpy
#import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.padding import PSS

SERVER_URL = 'http://127.0.0.1:6000'

def generate_tmp_user():
    """Generate a random temporary username for the session."""
    return f"tmpuser_{uuid.uuid4().hex[:8]}"

TMP_USER = generate_tmp_user()

def rsa_oaep_b64(pubkey, raw: bytes) -> str:
    """Encrypt bytes with RSA-OAEP(SHA-256) and return base-64 text."""
    cipher = pubkey.encrypt(
        raw,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(cipher).decode('utf-8')

def forgot_key(username: str, password: str):
    """Run a fresh ClientHello and then ForgotKey to recover the long-term key."""
    tmp_user = generate_tmp_user()

    # 1. ClientHello → get new temporary RSA key
    hello = requests.get(f"{SERVER_URL}/ClientHello",
                         params={"TmpUser": tmp_user}).json()
    tmp_pub = int.from_bytes(base64.b64decode(hello["TmpPublicKey"]), "big")
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    tmp_pubkey = RSAPublicNumbers(e=65537, n=tmp_pub).public_key()

    # 2. ForgotKey
    params = {
        "TmpUser":  tmp_user,
        "EncUser":  rsa_oaep_b64(tmp_pubkey, username.encode()),
        "EncPass":  rsa_oaep_b64(tmp_pubkey, password.encode()),
    }
    r = requests.get(f"{SERVER_URL}/ForgotKey", params=params)
    print("Server /ForgotKey response:", r.json())

def get_result(username: str, password: str, persistent_pubkey):
    """Stage 5: fetch MPC result."""
    enc_pass = rsa_oaep_b64(persistent_pubkey, password.encode())

    params = {
        "User":    username,
        "EncPass": enc_pass,
    }
    r = requests.get(f"{SERVER_URL}/GetResult", params=params)
    r.raise_for_status()
    answer = r.json()
    print("Server /ComputationResult response:", answer)

if __name__ == '__main__':
    # --- Stage 1: ClientHello ---
    resp = requests.get(f"{SERVER_URL}/ClientHello", params={"TmpUser": TMP_USER})
    resp.raise_for_status()

    data = resp.json()
    print("Server /ServerHello response:", data)
    assert data["TMPUser"] == TMP_USER     # verify ServerHello response with TMPUser echo

    # Load the public key from base64 format (server sends raw key bytes)
    tmp_public_key_bytes = base64.b64decode(data["TmpPublicKey"])
    
    # Convert raw RSA key bytes to cryptography RSA key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    from cryptography.hazmat.primitives.asymmetric import rsa
    
    # Extract modulus from the raw bytes
    modulus = int.from_bytes(tmp_public_key_bytes, byteorder='big')
    exponent = 65537  # Default RSA exponent
    
    # Create RSA public key
    rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
    tmp_public_key = rsa_public_numbers.public_key()

    # We store the quote, but do _not_ compare it per the TA’s Q&A
    quote_b64 = data["Quote"]
    
    # --- Stage 2: RegisterUser ---
    # Generate unique username, password, and random nonce
    unique_username = f"user_{uuid.uuid4().hex[:8]}"
    unique_password = f"pass_{uuid.uuid4().hex[:8]}"
    random_nonce = str(uuid.uuid4().int)[:8]  # Random 8-digit number
    
    print(f"Generated - Username: {unique_username}, Password: {unique_password}, Nonce: {random_nonce}")
    
    params = {
        "TmpUser":  TMP_USER,
        "EncUser":  rsa_oaep_b64(tmp_public_key, unique_username.encode()),
        "EncPass":  rsa_oaep_b64(tmp_public_key, unique_password.encode()),
        "EncNonce": rsa_oaep_b64(tmp_public_key, random_nonce.encode()),
    }
    resp2 = requests.get(f"{SERVER_URL}/RegisterUser", params=params)
    resp2_data = resp2.json()
    print("Server /RegisterUser response:", resp2_data)
    
    # Check if registration was successful
    if "Error" in resp2_data:
        print(f"Registration failed: {resp2_data['Error']}")
        exit(1)
    
    # --- Stage 3: SecretInfo ---
    # Get the persistent public key from the registration response
    if "PersistentPublicKey" not in resp2_data:
        print("Error: Server did not return PersistentPublicKey")
        exit(1)
    
    pubkey_b64 = resp2_data["PersistentPublicKey"]
    
    # Convert base64 raw key bytes to cryptography RSA key
    pubkey_bytes = base64.b64decode(pubkey_b64)
    modulus = int.from_bytes(pubkey_bytes, byteorder='big')
    exponent = 65537  # Default RSA exponent
    
    # Create RSA public key
    rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
    pers_pubkey = rsa_public_numbers.public_key()
    
    # Encrypt the secret data (replace with your actual secret data)
    secret_plain = str(random.randint(10, 100)).encode()  # TODO: what should be here?
    enc_secret = rsa_oaep_b64(pers_pubkey, secret_plain)
    
    # Send SecretInfo with username and encrypted data
    params_si = {
        "User": unique_username,  # Use the actual username we generated
        "EncData": enc_secret
    }
    resp3 = requests.get(f"{SERVER_URL}/SecretInfo", params=params_si)
    print("Server /SecretInfo response:", resp3.json())
    
    # --- Stage 4: ForgotKey (simulate key recovery) ---
    print("\n--- Simulating key recovery with ForgotKey ---")
    forgot_key(unique_username, unique_password)

        # --- Stage 5: GetResult ---
    print("\n--- Asking for the MPC outcome with GetResult ---")
    get_result(unique_username, unique_password, pers_pubkey)
