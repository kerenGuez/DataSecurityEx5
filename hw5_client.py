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

if __name__ == '__main__':
    # --- Stage 1: ClientHello ---
    resp = requests.get(f"{SERVER_URL}/ClientHello", params={"TmpUser": TMP_USER})
    resp.raise_for_status()

    data = resp.json()
    assert data["Message"] == "ServerHello"     # verify ServerHello response

    # Rebuild the public key from (n, e)
    n = int.from_bytes(base64.b64decode(data["TmpPublicKey_n"]), 'big')
    e = int(data["TmpPublicKey_e"])
    tmp_public_key = rsa.RSAPublicNumbers(e, n).public_key(default_backend())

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
    print("Server /RegisterUser response:", resp2.json())
