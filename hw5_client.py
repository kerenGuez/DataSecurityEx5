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

SERVER_URL = 'http://127.0.0.1:5000'

if __name__ == '__main__':
    resp = requests.get(f"{SERVER_URL}/ClientHello?TmpUser=TmpNameOfUser")
    Quote = resp.json()["Quote"]
    TMP_pubkey_pem = resp.json()["TmpPublicKey"]
    TmpPublicKey = TMP_pubkey_pem.encode("utf-8")
    tmp_public_key = serialization.load_pem_public_key(TmpPublicKey)
    
    # Example on a possible usage of encryption on client side
    username_bytes = b"Username"
    EncUser = tmp_public_key.encrypt(username_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    password_bytes = b"password"
    EncPass = tmp_public_key.encrypt(password_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    nonce_bytes = b"1234"
    EncNonce = tmp_public_key.encrypt(nonce_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    encoded_EncUser = base64.b64encode(EncUser).decode('utf-8')
    encoded_EncPass = base64.b64encode(EncPass).decode('utf-8')
    encoded_EncNonce = base64.b64encode(EncNonce).decode('utf-8')

    params = {
        "TmpUser":"TmpNameOfUser",
        "EncUser": encoded_EncUser,
        "EncPass": encoded_EncPass,
        "EncNonce" : encoded_EncNonce,
    }
    resp = requests.get(f"{SERVER_URL}/RegisterUser", params=params)
