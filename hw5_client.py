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

def client_hello(tmp_user: str):
    """
    Step 1: ClientHello – Client -> Server (TMPUser)
    The client sends a temporary username that will be used for initial identification.
    """
    resp = requests.get(f"{SERVER_URL}/ClientHello", params={"TmpUser": tmp_user})
    resp.raise_for_status()
    return resp.json()

def server_hello_verification(data, tmp_user: str):
    """
    Step 2: ServerHello(Quote, TMPUser, TmpPublicKey) – Server -> Client
    Response to the client's ClientHello message. The server response contains the temporary public key along with a quote.
    """
    print("Server /ServerHello response:", data)
    assert data["TMPUser"] == tmp_user     # verify ServerHello response with TMPUser echo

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

    # We store the quote, but do _not_ compare it per the TA's Q&A
    quote_b64 = data["Quote"]
    
    return tmp_public_key, quote_b64

def register_user(tmp_user: str, tmp_public_key, username: str, password: str, nonce: str):
    """
    Step 3: RegisterUser(TMPUser, EncryptedTMPPK(Username, Password, Nonce)) – Client -> Server
    A message used to register a new user in the system. Each registration includes a nonce to prevent replay attacks.
    """
    params = {
        "TmpUser":  tmp_user,
        "EncUser":  rsa_oaep_b64(tmp_public_key, username.encode()),
        "EncPass":  rsa_oaep_b64(tmp_public_key, password.encode()),
        "EncNonce": rsa_oaep_b64(tmp_public_key, nonce.encode()),
    }
    resp = requests.get(f"{SERVER_URL}/RegisterUser", params=params)
    resp.raise_for_status()
    return resp.json()

def register_user_success_handling(resp_data):
    """
    Step 4: RegisterUserSuccess(PersistentPublicKey) – Server -> Client
    Message confirming successful user registration and sending the public key to the client.
    """
    print("Server /RegisterUser response:", resp_data)
    
    # Check if registration was successful
    if "Error" in resp_data:
        print(f"Registration failed: {resp_data['Error']}")
        return None
    
    # Get the persistent public key from the registration response
    if "PersistentPublicKey" not in resp_data:
        print("Error: Server did not return PersistentPublicKey")
        return None
    
    pubkey_b64 = resp_data["PersistentPublicKey"]
    
    # Convert base64 raw key bytes to cryptography RSA key
    pubkey_bytes = base64.b64decode(pubkey_b64)
    modulus = int.from_bytes(pubkey_bytes, byteorder='big')
    exponent = 65537  # Default RSA exponent
    
    # Create RSA public key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
    pers_pubkey = rsa_public_numbers.public_key()
    
    return pers_pubkey

def secret_info(username: str, pers_pubkey, secret_data: bytes):
    """
    Step 5: SecretInfo(User, EncryptedPersistentPublicKey(Data)) – Client -> Server
    A message allowing the user to send their secret data, encrypted using the fixed public key.
    """
    enc_secret = rsa_oaep_b64(pers_pubkey, secret_data)
    
    # Send SecretInfo with username and encrypted data
    params_si = {
        "User": username,
        "EncData": enc_secret
    }
    resp = requests.get(f"{SERVER_URL}/SecretInfo", params=params_si)
    resp.raise_for_status()
    return resp.json()

def data_received_handling(resp_data):
    """
    Step 6: DataReceived(Ack) – Server -> Client
    Server side: Acknowledgment of receipt of the secret data.
    """
    print("Server /SecretInfo response:", resp_data)

def forgot_key(username: str, password: str):
    """
    Step 7: ForgotKey(TMPUser, EncryptedTMPPK(User, Password)) – Client -> Server
    A message that the client can send if it has crashed or lost its public key, allowing it to recover the key.
    Note: Before sending this message, the client must rerun the ServerHello–ClientHello exchange to obtain a new temporary public key.
    """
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
    r.raise_for_status()
    print("Server /ForgotKey response:", r.json())
    return r.json()

def get_result(username: str, password: str, persistent_pubkey):
    """
    Step 8: GetResult(User, EncryptedPersistentPublicKey(EncryptedPassword)) – Client -> Server
    A request to receive the result of the multi-party computation.
    """
    enc_pass = rsa_oaep_b64(persistent_pubkey, password.encode())

    params = {
        "User":    username,
        "EncPass": enc_pass,
    }
    r = requests.get(f"{SERVER_URL}/GetResult", params=params)
    r.raise_for_status()
    answer = r.json()
    print("Server /ComputationResult response:", answer)
    return answer

def result_handling(answer):
    """
    Step 9: Result(ComputationResult) – Server -> Client
    Sending the result of the multi-party computation.
    """
    print("MPC Result:", answer)

if __name__ == '__main__':
    # Generate unique temporary username for this session
    TMP_USER = generate_tmp_user()
    
    # Generate unique username, password, and random nonce for registration
    unique_username = f"user_{uuid.uuid4().hex[:8]}"
    unique_password = f"pass_{uuid.uuid4().hex[:8]}"
    random_nonce = str(uuid.uuid4().int)[:8]  # Random 8-digit number
    
    print(f"Generated - Username: {unique_username}, Password: {unique_password}, Nonce: {random_nonce}")
    
    # --- Stage 1: ClientHello ---
    data = client_hello(TMP_USER)
    
    # --- Stage 2: ServerHello verification ---
    tmp_public_key, quote_b64 = server_hello_verification(data, TMP_USER)
    
    # --- Stage 3: RegisterUser ---
    resp2_data = register_user(TMP_USER, tmp_public_key, unique_username, unique_password, random_nonce)
    
    # --- Stage 4: RegisterUserSuccess handling ---
    pers_pubkey = register_user_success_handling(resp2_data)
    if pers_pubkey is None:
        exit(1)
    
    # --- Stage 5: SecretInfo ---
    secret_plain = str(random.randint(10, 100)).encode()  # TODO: what should be here?
    resp3_data = secret_info(unique_username, pers_pubkey, secret_plain)
    
    # --- Stage 6: DataReceived handling ---
    data_received_handling(resp3_data)
    
    # --- Stage 7: ForgotKey (simulate key recovery) ---
    print("\n--- Simulating key recovery with ForgotKey ---")
    forgot_key(unique_username, unique_password)

    # --- Stage 8: GetResult ---
    print("\n--- Asking for the MPC outcome with GetResult ---")
    answer = get_result(unique_username, unique_password, pers_pubkey)
    
    # --- Stage 9: Result handling ---
    result_handling(answer)
