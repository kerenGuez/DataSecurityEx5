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

import tpm2_pytss
from tpm2_pytss import *
from collections import defaultdict

TMP_USERS = defaultdict(dict)
MAX_TMP_USERS = None  # Will be set by querying TPM
USER_DB = {}  # Store registered users: username -> {password, nonce, persistent_handle, pubkey_pem}

app = Flask(__name__)

def get_tpm_transient_limit():
    """Query TPM for maximum number of transient objects supported"""
    global MAX_TMP_USERS
    try:
        tpm_context = ESAPI()
        caps = tpm_context.get_capability(TPM2_CAP.TPM_PROPERTIES, TPM2_PT_HR.TRANSIENT_MIN, 1)
        max_transient_objects = caps[1].data.tpmProperties[0].value
        print("TPM min transient objects (user limit):", max_transient_objects)
        MAX_TMP_USERS = max_transient_objects
        return True
    except Exception as e:
        print(f"Failed to query TPM transient limit: {e}")
        # Fallback to a conservative default
        MAX_TMP_USERS = 10
        return False

def create_rsa_template(signing=True) -> TPM2B_PUBLIC:
    object_attrs = (
        TPMA_OBJECT.USERWITHAUTH |
        TPMA_OBJECT.SENSITIVEDATAORIGIN
    )
    if signing:
        object_attrs |= TPMA_OBJECT.SIGN_ENCRYPT
    else:
        object_attrs |= TPMA_OBJECT.DECRYPT

    rsa_scheme = TPMT_RSA_SCHEME(scheme=TPM2_ALG.NULL)
    if signing:
        rsa_scheme = TPMT_RSA_SCHEME(
            scheme=TPM2_ALG.RSASSA,
            details=TPMU_ASYM_SCHEME(rsassa={"hashAlg": TPM2_ALG.SHA256})
        )

    return TPM2B_PUBLIC(
        publicArea=TPMT_PUBLIC(
            type=TPM2_ALG.RSA,
            nameAlg=TPM2_ALG.SHA256,
            objectAttributes=object_attrs,
            parameters=TPMU_PUBLIC_PARMS(
                rsaDetail=TPMS_RSA_PARMS(
                    symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                    scheme=rsa_scheme,
                    keyBits=2048,
                    exponent=0
                )
            ),
            unique=TPMU_PUBLIC_ID(rsa=TPM2B_PUBLIC_KEY_RSA(buffer=b""))
        )
    )


def build_full_pcr_selection():
    """Build PCR selection for PCRs 0-23"""
    return TPML_PCR_SELECTION.parse("sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23")

def generate_quote(esys: ESAPI, signing_handle: ESYS_TR) -> str:
    sig_scheme = TPMT_SIG_SCHEME(
        scheme=TPM2_ALG.RSASSA,
        details=TPMU_SIG_SCHEME(rsassa={"hashAlg": TPM2_ALG.SHA256})
    )
    pcr_selection = build_full_pcr_selection()
    qualifying_data = TPM2B_DATA(buffer=b"")
    quote, _ = esys.quote(
        sign_handle=signing_handle,
        qualifying_data=qualifying_data,
        in_scheme=sig_scheme,
        pcr_select=pcr_selection
    )
    return base64.b64encode(bytes(quote)).decode('utf-8')

@app.route('/ClientHello', methods=['GET'])
def ClientHello():
    TmpUser = request.args.get('TmpUser', None)
    if not TmpUser:
        return jsonify({"Error": "TmpUser missing"}), 400
    
    # Check if we've reached the maximum number of users (TPM transient object limit)
    if MAX_TMP_USERS is None:
        get_tpm_transient_limit()  # Initialize if not set
    
    if len(TMP_USERS) >= MAX_TMP_USERS:
        return jsonify({"Error": "Maximum number of temporary users reached"}), 503
    
    # Check if user already exists
    if TmpUser in TMP_USERS:
        return jsonify({"Error": "TmpUser already exists"}), 409

    try:
        # Initialize TPM context
        tpm_context = ESAPI()
        
        # 1) Create TPM signing key for quote generation
        signing_template = create_rsa_template(signing=True)
        signing_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(),
            in_public=signing_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # 2) Generate TPM quote using your existing function
        quote_b64 = generate_quote(tpm_context, signing_handle)
        
        # 3) Create temporary RSA key pair for client communication
        temp_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        
        # Get public key in PEM format
        public_key = temp_private_key.public_key()
        public_key_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        # 4) Store user data in memory
        TMP_USERS[TmpUser]['tpm_handle'] = signing_handle
        TMP_USERS[TmpUser]['private_key'] = temp_private_key

        # 5) Send back the ServerHello exactly as the spec requires
        return jsonify({
            "TMPUser":        TmpUser,
            "Quote":          quote_b64,
            "TmpPublicKey":   public_key_pem,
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
    
    if TmpUser not in TMP_USERS:
        return jsonify({"error": "Unknown TmpUser"}), 400

    try:
        # Get the private key from stored user data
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
        
        # Decode bytes to strings
        username = decrypted_user.decode('utf-8')
        password = decrypted_pass.decode('utf-8')
        nonce = decrypted_nonce.decode('utf-8')
        
        print(f"Decrypted - User: {username}, Pass: {password}, Nonce: {nonce}")
        
        # Check if user already exists
        if username in USER_DB:
            return jsonify({"Error": "User already registered"}), 409
        
        # Create asymmetric key pair identified with the password and stored in TPM
        try:
            # Initialize TPM context
            tpm_context = ESAPI()
            
            # Create a template for persistent key (identified with password)
            # Use password hash as part of the key creation
            password_hash = hashes.Hash(hashes.SHA256())
            password_hash.update(password.encode('utf-8'))
            password_digest = password_hash.finalize()
            
            # Create template for persistent key
            persistent_template = create_rsa_template(signing=False)  # For encryption/decryption
            
            # Try to create persistent key in TPM
            try:
                # Create primary key under OWNER hierarchy
                persistent_handle, _, _, _, _ = tpm_context.create_primary(
                    in_sensitive=TPM2B_SENSITIVE_CREATE(
                        sensitive=TPMS_SENSITIVE_CREATE(
                            userAuth=TPM2B_AUTH(buffer=password_digest[:16])  # Use password as auth
                        )
                    ),
                    in_public=persistent_template,
                    primary_handle=ESYS_TR.OWNER
                )
                
                # Load the key to get its public key
                pubkey_data = tpm_context.read_public(persistent_handle)
                # Extract RSA public key components
                rsa_parms = pubkey_data[0].publicArea.parameters.rsaDetail
                rsa_unique = pubkey_data[0].publicArea.unique.rsa
                
                # Convert TPM RSA key to cryptography RSA key
                from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
                from cryptography.hazmat.primitives.asymmetric import rsa
                
                # Extract modulus and exponent
                modulus = int.from_bytes(bytes(rsa_unique.buffer), byteorder='big')
                exponent = rsa_parms.exponent if rsa_parms.exponent != 0 else 65537
                
                # Create RSA public key
                rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
                rsa_public_key = rsa_public_numbers.public_key()
                
                # Convert to PEM format
                pubkey_pem = rsa_public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode()
                
            except Exception as tpm_error:
                print(f"TPM persistent key creation failed: {tpm_error}")
                # Fallback to regular RSA key
                user_private_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=2048,
                )
                user_public_key = user_private_key.public_key()
                pubkey_pem = user_public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode()
                persistent_handle = len(USER_DB) + 1000

        except Exception as key_error:
            print(f"Key creation failed: {key_error}")
            return jsonify({"Error": "Failed to create user key"}), 500

        # Save authentication data and nonce (for replay attack prevention)
        USER_DB[username] = {
            "password": password,  # Stored in plain text for ForgotKey identification
            "nonce": nonce,        # For replay attack prevention
            "persistent_handle": persistent_handle,
            "pubkey_pem": pubkey_pem
        }

        print(f"User {username} registered successfully with persistent handle {persistent_handle}")
        
        return jsonify({
            "Message": "RegisterUserSuccess",
            "PersistentPublicKey": pubkey_pem
        })
        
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
    # Initialize TPM transient limit before starting server
    if not get_tpm_transient_limit():
        print("Warning: Using fallback TPM transient limit of 10")
    
    # For Debugging
    # debugpy.listen(("0.0.0.0", 5678))
    # print("Waiting for debugger attach on port 5678...")
    # debugpy.wait_for_client()
    # debugpy.breakpoint() 
    app.run(host='0.0.0.0', port=6000)