from flask import Flask, request, jsonify, Response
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
import base64
#import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.padding import PSS

from collections import defaultdict

TMP_USERS = defaultdict(dict)

app = Flask(__name__)

def _create_temp_rsa_key():
    """Create a temporary 2048-bit RSA key for testing (software-based)."""
    try:
        # Create a software RSA key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        
        # Extract n and e
        public_numbers = public_key.public_numbers()
        n = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, 'big')
        e = public_numbers.e
        
        # Store the private key for later decryption
        return "software_key", n, e, private_key
        
    except Exception as e:
        print(f"RSA key generation failed: {e}")
        raise

def _quote_pcrs_0_23():
    """Produce a dummy quote for testing."""
    # Return a dummy quote for testing purposes
    return base64.b64encode(b"dummy_quote_for_testing_pcrs_0_23").decode("utf-8")

@app.route('/ClientHello', methods=['GET'])
def ClientHello():
    TmpUser = request.args.get('TmpUser', None)
    if not TmpUser:
        return jsonify({"Error": "TmpUser missing"}), 400

    try:
        # 1) Create the temp RSA key
        handle, n, e, private_key = _create_temp_rsa_key()

        # 2) Quote PCRs 0–23 (dummy for testing)
        quote_b64 = _quote_pcrs_0_23()

        # 3) Store handle and private key in memory for the next call
        TMP_USERS[TmpUser]['handle'] = handle
        TMP_USERS[TmpUser]['n'] = n
        TMP_USERS[TmpUser]['e'] = e
        TMP_USERS[TmpUser]['private_key'] = private_key

        # 4) Send back the ServerHello exactly as the spec requires
        return jsonify({
            "TMPUser":        TmpUser,
            "Quote":          quote_b64,
            "TmpPublicKey_n": base64.b64encode(n).decode("utf-8"),
            "TmpPublicKey_e": str(e),
        })

    except Exception as exc:
        log.error("Error in ClientHello", exc_info=exc)
        return jsonify({"Error": "Internal error"}), 500

@app.route('/RegisterUser', methods=['GET'])
def RegisterUser():
    TmpUser = request.args.get('TmpUser', 'None')
    encrypted_user = request.args.get('EncUser', 'None')
    encrypted_password = request.args.get('EncPass', 'None')
    encrypted_nonce = request.args.get('EncNonce', 'None')
    
    try:
        # Decrypt the data using the stored private key
        if TmpUser in TMP_USERS and 'private_key' in TMP_USERS[TmpUser]:
            private_key = TMP_USERS[TmpUser]['private_key']
            
            # Decrypt the encrypted data
            user_bytes = base64.b64decode(encrypted_user)
            user_pass = base64.b64decode(encrypted_password)
            user_nonce = base64.b64decode(encrypted_nonce)
            
            # Decrypt using OAEP
            decrypted_user = private_key.decrypt(
                user_bytes,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            decrypted_pass = private_key.decrypt(
                user_pass,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            decrypted_nonce = private_key.decrypt(
                user_nonce,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            print(f"Decrypted - User: {decrypted_user}, Pass: {decrypted_pass}, Nonce: {decrypted_nonce}")
            
        return jsonify({"Message": "RegisterUserSuccess"})
    except Exception as e:
        print(f"Decryption error: {e}")
        return jsonify({"Error": "Decryption failed"}), 500

@app.route('/SecretInfo', methods=['GET'])
def SecretInfo():
    return jsonify({"Message": "DataReceived"})

@app.route('/ForgotKey', methods=['GET'])
def ForgotKey():
    return jsonify({"Message": "RegisterUserSuccess"})

@app.route('/ReceiveResult', methods=['GET'])
def ReceiveResult():
    return jsonify({"Message": "ComputationResult"})

if __name__ == '__main__':
    # For Debugging
    # debugpy.listen(("0.0.0.0", 5678))
    # print("Waiting for debugger attach on port 5678...")
    # debugpy.wait_for_client()
    # debugpy.breakpoint() 
    app.run(host='0.0.0.0', port=5000)