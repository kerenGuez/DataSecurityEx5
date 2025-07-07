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

app = Flask(__name__)

tmp_users = {}  # TmpUser → temporary private key
user_db = {}    # username → { password, nonce, persistent_handle, pubkey_pem }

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
        
        # Get public key components
        public_key = temp_private_key.public_key()
        n = public_key.public_numbers().n
        e = public_key.public_numbers().e
        
        # Convert n to bytes for base64 encoding
        n_bytes = n.to_bytes((n.bit_length() + 7) // 8, byteorder='big')

        # 4) Store user data in memory
        TMP_USERS[TmpUser]['tpm_handle'] = signing_handle
        TMP_USERS[TmpUser]['n'] = n_bytes
        TMP_USERS[TmpUser]['e'] = e
        TMP_USERS[TmpUser]['private_key'] = temp_private_key

        # 5) Send back the ServerHello exactly as the spec requires
        return jsonify({
            "TMPUser":        TmpUser,
            "Quote":          quote_b64,
            "TmpPublicKey_n": base64.b64encode(n_bytes).decode("utf-8"),
            "TmpPublicKey_e": str(e),
        })

    except Exception as exc:
        log.error("Error in ClientHello", exc_info=exc)
        return jsonify({"Error": "Internal error"}), 500

# ===================== /RegisterUser =====================
@app.route('/RegisterUser', methods=['GET'])
def register_user():
    tmp_user = request.args.get("TmpUser")
    enc_user = request.args.get("EncUser")
    enc_pass = request.args.get("EncPass")
    enc_nonce = request.args.get("EncNonce")

    if tmp_user not in tmp_users:
        return jsonify({"error": "Unknown TmpUser"}), 400

    private_key = tmp_users[tmp_user]

    try:
        # Decrypt incoming fields
        user = private_key.decrypt(deserialize_base64(enc_user), padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

        password = private_key.decrypt(deserialize_base64(enc_pass), padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

        nonce = private_key.decrypt(deserialize_base64(enc_nonce), padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)).decode()

        print(f"[+] Registering: {user} / {password} / {nonce}")

        # ===== TPM persistent key creation =====
        with ESAPI() as sapi_ctx:
            pub_area = TPMT_PUBLIC(
                type=TPM2_ALG.RSA,
                nameAlg=TPM2_ALG.SHA256,
                objectAttributes=(
                    TPMA_OBJECT.DECRYPT |
                    TPMA_OBJECT.SIGN_ENCRYPT |
                    TPMA_OBJECT.USERWITHAUTH |
                    TPMA_OBJECT.FIXEDTPM |
                    TPMA_OBJECT.FIXEDPARENT |
                    TPMA_OBJECT.SENSITIVEDATAORIGIN
                ),
                parameters=TPMU_PUBLIC_PARMS(
                    rsaDetail=TPMS_RSA_PARMS(
                        symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                        scheme=TPMT_RSA_SCHEME(scheme=TPM2_ALG.NULL),
                        keyBits=2048,
                        exponent=0
                    )
                ),
                unique=TPMU_PUBLIC_ID(rsa=TPM2B_PUBLIC_KEY_RSA(buffer=b""))
            )

            primary_handle, out_pub, _, _, _ = sapi_ctx.create_primary(
                primary_handle=ESYS_TR.OWNER,
                in_sensitive=TPM2B_SENSITIVE_CREATE(sensitive=TPMS_SENSITIVE_CREATE()),
                in_public = TPM2B_PUBLIC(publicArea=pub_area)
            )

            # Assign a persistent handle for this user
            persistent_handle = 0x81000000 + len(user_db)
            sapi_ctx.evict_control(ESYS_TR.OWNER, primary_handle, persistent_handle)

            # Convert TPM public key to PEM
            rsa_pub = out_pub.publicArea.unique.rsa.buffer
            rsa_n = int.from_bytes(rsa_pub, byteorder='big')

            public_key = rsa.RSAPublicNumbers(
                e=65537,
                n=rsa_n
            ).public_key()

            pubkey_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode()

        # ===== Save to database =====
        user_db[user] = {
            "password": password,
            "nonce": nonce,
            "persistent_handle": persistent_handle,
            "pubkey_pem": pubkey_pem
        }

        return jsonify({
            "Message": "RegisterUserSuccess",
            "PersistentPublicKey": pubkey_pem
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500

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