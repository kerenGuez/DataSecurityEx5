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

app = Flask(__name__)

@app.route('/ClientHello', methods=['GET'])
def ClientHello():
    TmpUser = request.args.get('TmpUser', 'None')
    return jsonify({"Message": "ServerHello"})

@app.route('/RegisterUser', methods=['GET'])
def RegisterUser():
    TmpUser = request.args.get('TmpUser', 'None')
    encrypted_user = request.args.get('EncUser', 'None')
    encrypted_password = request.args.get('EncPass', 'None')
    encrypted_nonce = request.args.get('EncNonce', 'None')
    user_bytes = base64.b64decode(encrypted_user)
    user_pass = base64.b64decode(encrypted_password)
    user_nonce = base64.b64decode(encrypted_nonce)
    return jsonify({"Message": "RegisterUserSuccess"})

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
    debugpy.listen(("0.0.0.0", 5678))
    print("Waiting for debugger attach on port 5678...")
    debugpy.wait_for_client()
    debugpy.breakpoint() 
    app.run(host='0.0.0.0', port=5000)
