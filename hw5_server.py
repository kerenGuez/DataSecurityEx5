from flask import Flask, request, jsonify, Response
################ SERVER IMPORT PART ################
import json
import os
import logging as log
################ GENERAL IMPORT PART ################
import base64
#import pytest

import tpm2_pytss
from tpm2_pytss import *
from collections import defaultdict

TMP_USERS = defaultdict(dict)
MAX_TMP_USERS = None  # Will be set by querying TPM
USER_DB = {}  # Store registered users: username -> {password, nonce, pubkey_b64, persistent_template}

app = Flask(__name__)


def extract_rsa_public_key(tpm_context, handle):
    """Extract RSA public key modulus in base64 format"""
    try:
        pubkey_data = tpm_context.read_public(handle)
        rsa_unique = pubkey_data[0].publicArea.unique.rsa
        
        # Convert TPM RSA key modulus to base64 format for transmission
        # Extract modulus and convert to base64
        modulus_bytes = bytes(rsa_unique.buffer)
        pubkey_b64 = base64.b64encode(modulus_bytes).decode()
        
        return pubkey_b64
    except Exception as e:
        log.error(f"Failed to extract RSA public key: {e}")
        raise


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


def build_rsa_key_spec(is_signing_key=False) -> TPM2B_PUBLIC:
    """Construct RSA key specification with appropriate attributes and scheme"""
    # Initialize base object attributes
    key_flags = TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.USERWITHAUTH
    
    # Add signing or decryption capability based on key type
    if is_signing_key:
        key_flags |= TPMA_OBJECT.SIGN_ENCRYPT
        # Configure signing scheme for quote generation
        key_scheme = TPMT_RSA_SCHEME(
            scheme=TPM2_ALG.RSASSA,
            details=TPMU_ASYM_SCHEME(rsassa={"hashAlg": TPM2_ALG.SHA256})
        )
    else:
        key_flags |= TPMA_OBJECT.DECRYPT
        # Use NULL scheme for encryption/decryption keys
        key_scheme = TPMT_RSA_SCHEME(scheme=TPM2_ALG.NULL)

    # Build the complete public key specification
    return TPM2B_PUBLIC(
        publicArea=TPMT_PUBLIC(
            type=TPM2_ALG.RSA,
            nameAlg=TPM2_ALG.SHA256,
            objectAttributes=key_flags,
            parameters=TPMU_PUBLIC_PARMS(
                rsaDetail=TPMS_RSA_PARMS(
                    symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                    scheme=key_scheme,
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


def create_tpm_attestation_quote(tpm_context: ESAPI, quote_key_handle: ESYS_TR) -> str:
    """Generate TPM attestation quote for remote attestation"""
    # Define signature scheme for quote signing
    quote_signature_config = TPMT_SIG_SCHEME(
        scheme=TPM2_ALG.RSASSA,
        details=TPMU_SIG_SCHEME(rsassa={"hashAlg": TPM2_ALG.SHA256})
    )
    
    # Select PCRs to include in quote (all PCRs 0-23)
    pcr_list = build_full_pcr_selection()
    
    # No additional qualifying data needed
    extra_data = TPM2B_DATA(buffer=b"")
    
    # Generate the quote using TPM
    attestation_result, _ = tpm_context.quote(
        sign_handle=quote_key_handle,
        qualifying_data=extra_data,
        in_scheme=quote_signature_config,
        pcr_select=pcr_list
    )
    
    # Convert quote to base64 string for transmission
    return base64.b64encode(bytes(attestation_result)).decode('utf-8')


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
        signing_template = build_rsa_key_spec(is_signing_key=True)
        signing_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(),
            in_public=signing_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # 2) Generate TPM attestation quote
        quote_b64 = create_tpm_attestation_quote(tpm_context, signing_handle)
        
        # 3) Create temporary TPM key pair for client communication
        temp_template = build_rsa_key_spec(is_signing_key=False)  # For encryption/decryption
        temp_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # Get public key from TPM
        pubkey_data = tpm_context.read_public(temp_handle)
        rsa_unique = pubkey_data[0].publicArea.unique.rsa
        
        # Convert to base64 format (raw modulus)
        pubkey_bytes = bytes(rsa_unique.buffer)
        public_key_b64 = base64.b64encode(pubkey_bytes).decode()

        # 4) Store user data in memory
        TMP_USERS[TmpUser]['temp_template'] = temp_template  # Store the template to recreate the key

        # 5) Clean up TPM handles to free up transient object space
        tpm_context.flush_context(signing_handle)
        tpm_context.flush_context(temp_handle)

        # 6) Send back the ServerHello exactly as the spec requires
        return jsonify({
            "TMPUser":        TmpUser,
            "Quote":          quote_b64,
            "TmpPublicKey":   public_key_b64,
        })

    except Exception as exc:
        log.error("Error in ClientHello", exc_info=exc)
        return jsonify({"Error": "Internal error"}), 500


@app.route('/RegisterUser', methods=['GET'])
def RegisterUser():
    TmpUser = request.args.get('TmpUser')
    encrypted_user = request.args.get('EncUser')
    encrypted_password = request.args.get('EncPass')
    encrypted_nonce = request.args.get('EncNonce')
    
    # Input validation
    if not all([TmpUser, encrypted_user, encrypted_password, encrypted_nonce]):
        return jsonify({"Error": "Missing required parameters"}), 400
    
    if TmpUser not in TMP_USERS:
        return jsonify({"Error": "Unknown TmpUser"}), 400

    try:
        # Get the temporary key template from stored user data
        temp_template = TMP_USERS[TmpUser]['temp_template']
        
        # Create new TPM context and recreate the temporary key
        tpm_context = ESAPI()
        temp_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # Decrypt user data
        user_bytes = base64.b64decode(encrypted_user)
        try:
            decrypted_user = tpm_context.rsa_decrypt(
                temp_handle,
                user_bytes,
                in_scheme=TPMT_RSA_DECRYPT(
                    scheme=TPM2_ALG.OAEP,
                    details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
                ),
                label=None
            )
        except Exception as decrypt_error:
            print(f"User data decryption failed: {decrypt_error}")
            raise
        
        # Decrypt password data
        user_pass = base64.b64decode(encrypted_password)
        try:
            decrypted_pass = tpm_context.rsa_decrypt(
                temp_handle,
                user_pass,
                in_scheme=TPMT_RSA_DECRYPT(
                    scheme=TPM2_ALG.OAEP,
                    details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
                ),
                label=None
            )
        except Exception as decrypt_error:
            print(f"Password data decryption failed: {decrypt_error}")
            raise
        
        # Decrypt nonce data
        user_nonce = base64.b64decode(encrypted_nonce)
        try:
            decrypted_nonce = tpm_context.rsa_decrypt(
                temp_handle,
                user_nonce,
                in_scheme=TPMT_RSA_DECRYPT(
                    scheme=TPM2_ALG.OAEP,
                    details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
                ),
                label=None
            )
        except Exception as decrypt_error:
            print(f"Nonce data decryption failed: {decrypt_error}")
            raise
        
        # Convert TPM data to bytes and decode to strings
        username = bytes(decrypted_user).decode('utf-8')
        password = bytes(decrypted_pass).decode('utf-8')
        nonce = bytes(decrypted_nonce).decode('utf-8')
        
        # Clean up the temporary TPM handle
        tpm_context.flush_context(temp_handle)
        
        print(f"Decrypted - User: {username}, Pass: {password}, Nonce: {nonce}")
        
        # Clean up the temporary user since registration is complete
        del TMP_USERS[TmpUser]
        
        # Check if user already exists
        if username in USER_DB:
            return jsonify({"Error": "User already registered"}), 409
        
        # Create asymmetric key pair identified with the password and stored in TPM
        try:
            # Initialize TPM context
            tpm_context = ESAPI()
            
            # Create a template for persistent key (identified with password)
            # Use password directly as auth (avoiding external crypto libraries)
            
            # Create template for persistent key
            persistent_template = build_rsa_key_spec(is_signing_key=False)  # For encryption/decryption
            
            # Try to create persistent key in TPM
            try:
                # Create primary key under OWNER hierarchy
                persistent_handle, _, _, _, _ = tpm_context.create_primary(
                    in_sensitive=TPM2B_SENSITIVE_CREATE(
                        sensitive=TPMS_SENSITIVE_CREATE(
                            userAuth=TPM2B_AUTH(buffer=password.encode('utf-8')[:16])  # Use password directly as auth
                        )
                    ),
                    in_public=persistent_template,
                    primary_handle=ESYS_TR.OWNER
                )
                
                # Extract the public key using the improved function
                pubkey_b64 = extract_rsa_public_key(tpm_context, persistent_handle)
                
                # Clean up the persistent handle to free up transient object space
                tpm_context.flush_context(persistent_handle)
                
            except Exception as tpm_error:
                print(f"TPM persistent key creation failed: {tpm_error}")
                # No fallback - TPM is required for server
                return jsonify({"Error": "TPM key creation failed"}), 500

        except Exception as key_error:
            print(f"Key creation failed: {key_error}")
            return jsonify({"Error": "Failed to create user key"}), 500

        # Save authentication data and nonce (for replay attack prevention)
        USER_DB[username] = {
            "password": password,  # Stored in plain text for ForgotKey identification
            "nonce": nonce,        # For replay attack prevention
            "pubkey_b64": pubkey_b64,
            "persistent_template": persistent_template  # Store template to recreate key
        }

        print(f"User {username} registered successfully with fixed public key")
        
        return jsonify({
            "Message": "RegisterUserSuccess",
            "FixedPublicKey": pubkey_b64
        })
        
    except Exception as e:
        print(f"Decryption error: {e}")
        return jsonify({"Error": "Decryption failed"}), 500


@app.route('/SecretInfo', methods=['GET'])
def SecretInfo():
    user = request.args.get("User")
    enc_data_b = request.args.get("EncData")
    
    # Sanity checks
    if not user or not enc_data_b:
        return jsonify({"Error": "Missing User or EncData"}), 400
    
    if user not in USER_DB:
        return jsonify({"Error": "Unknown user"}), 404
    
    try:
        # Get the encrypted data
        cipher = base64.b64decode(enc_data_b)
        
        # Get the TPM persistent template and password from user data
        user_data = USER_DB[user]
        persistent_template = user_data.get("persistent_template")
        password = user_data.get("password")
        
        # Recreate the persistent key using the same template and password
        try:
            tpm_context = ESAPI()
            
            # Recreate the persistent key using password directly as auth
            persistent_handle, _, _, _, _ = tpm_context.create_primary(
                in_sensitive=TPM2B_SENSITIVE_CREATE(
                    sensitive=TPMS_SENSITIVE_CREATE(
                        userAuth=TPM2B_AUTH(buffer=password.encode('utf-8')[:16])  # Use password directly as auth
                    )
                ),
                in_public=persistent_template,
                primary_handle=ESYS_TR.OWNER
            )
            
            # Decrypt using the recreated key
            plain = tpm_context.rsa_decrypt(
                persistent_handle,
                cipher,
                in_scheme=TPMT_RSA_DECRYPT(
                    scheme=TPM2_ALG.OAEP,
                    details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
                ),
                label=None
            )
            
            # Clean up the recreated handle
            tpm_context.flush_context(persistent_handle)
            
        except Exception as tpm_error:
            print(f"TPM decryption failed: {tpm_error}")
            # Per spec: "otherwise – do nothing" (silent failure)
            return Response(status=204)  # No Content
        
        # Convert TPM data to bytes and decode
        secret_data = bytes(plain).decode('utf-8')
        print(f"Decrypted secret data for user {user}: {secret_data}")
        
        # Store the secret data in the database
        if "secret_data" not in user_data:
            user_data["secret_data"] = []
        user_data["secret_data"].append(secret_data)
        
        return jsonify({"Message": "DataReceived"})
        
    except Exception as e:
        print(f"Decryption error for user {user}: {e}")
        # Per spec: "otherwise – do nothing" (silent failure)
        return Response(status=204)  # No Content


@app.route('/ForgotKey', methods=['GET'])
def ForgotKey():
    """Recover a user's fixed public key after it was lost on the client.
       Input (GET params):
           TmpUser   - the temporary username created in ClientHello
           EncUser   - base-64 of RSA-OAEP(SHA-256)-encrypted real username
           EncPass   - base-64 of RSA-OAEP(SHA-256)-encrypted password
       Output (on success):
           { "Message": "RegisterUserSuccess",
             "FixedPublicKey": <base-64 raw modulus of RSA key> }
    """
    tmp_user = request.args.get("TmpUser")
    enc_user_b64 = request.args.get("EncUser")
    enc_pass_b64 = request.args.get("EncPass")

    # -------- basic checks --------
    if not tmp_user or not enc_user_b64 or not enc_pass_b64:
        return jsonify({"Error": "Missing parameters"}), 400
    if tmp_user not in TMP_USERS:
        return jsonify({"Error": "Unknown TmpUser"}), 400

    # -------- recreate the temporary TPM key used for encryption --------
    temp_template = TMP_USERS[tmp_user]["temp_template"]
    try:
        tpm = ESAPI()
        temp_handle, *_ = tpm.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )

        # decrypt username
        plain_user = tpm.rsa_decrypt(
            temp_handle,
            base64.b64decode(enc_user_b64),
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        # decrypt password
        plain_pass = tpm.rsa_decrypt(
            temp_handle,
            base64.b64decode(enc_pass_b64),
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        # done with the handle
        tpm.flush_context(temp_handle)
    except Exception as e:
        print("ForgotKey decrypt failed:", e)
        return jsonify({"Error": "Decrypt failed"}), 400

    username = bytes(plain_user).decode()
    password = bytes(plain_pass).decode()

    # -------- look up persistent record & verify password --------
    record = USER_DB.get(username)
    if record is None:
        return jsonify({"Error": "Unknown user"}), 404
    if record["password"] != password:
        return jsonify({"Error": "Bad credentials"}), 403

    # Clean up the temporary user since ForgotKey is complete
    del TMP_USERS[tmp_user]

    # -------- success --------
    return jsonify({
        "Message": "RegisterUserSuccess",
        "FixedPublicKey": record["pubkey_b64"]
    })


def compute_mpc_result():
    """Return (num_participants:int, average:float | None).
    
    A participant counts only once, even if they sent several values.
    If no inputs were submitted yet, average is None.
    """
    values = []
    for record in USER_DB.values():
        vals = record.get("secret_data", [])   # every SecretInfo appends here
        if vals:
            # keep only the *last* value each user sent – per spec that's enough
            values.append(float(vals[-1]))
    if not values:
        return 0, None
    return len(values), sum(values) / len(values)


@app.route('/GetResult', methods=['GET'])
def GetResult():
    """
    Step 8 – client asks for the MPC outcome.
    
    Query parameters
    ----------------
    User     : plain-text username
    EncPass  : base-64 of RSA-OAEP(SHA-256)-encrypted *password*
               using the user's **persistent** public key
    """
    user = request.args.get("User")
    enc_pass_b64 = request.args.get("EncPass")
    if not user or not enc_pass_b64:
        return jsonify({"Error": "Missing parameters"}), 400

    record = USER_DB.get(user)
    if record is None:
        return jsonify({"Error": "Unknown user"}), 404

    # 1  Decrypt the password with the persistent key
    try:
        cipher = base64.b64decode(enc_pass_b64)
        tpm = ESAPI()
        
        # Recreate the persistent key using the same template and password
        persistent_template = record.get("persistent_template")
        password = record.get("password")
        
        # Recreate the persistent key using password directly as auth
        persistent_handle, _, _, _, _ = tpm.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(
                sensitive=TPMS_SENSITIVE_CREATE(
                    userAuth=TPM2B_AUTH(buffer=password.encode('utf-8')[:16])  # Use password directly as auth
                )
            ),
            in_public=persistent_template,
            primary_handle=ESYS_TR.OWNER
        )

        plain = tpm.rsa_decrypt(
            persistent_handle,
            cipher,
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        supplied_password = bytes(plain).decode("utf-8")
        
        # Clean up the recreated handle
        tpm.flush_context(persistent_handle)
        
    except Exception as e:
        print("Password decryption failed:", e)
        return jsonify({"Error": "Decrypt failed"}), 400

    # 2  Verify password
    if supplied_password != record["password"]:
        return jsonify({"Error": "Bad credentials"}), 403

    # 3  Compute the MPC outcome
    num_participants, avg = compute_mpc_result()

    return jsonify({
        "Message":          "ComputationResult",
        "NumParticipants":  num_participants,
        "Result":           avg          # may be null if no data yet
    })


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