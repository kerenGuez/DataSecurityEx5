from flask import Flask, request, jsonify, Response
################ SERVER IMPORT PART ################
import json
import os
import logging as log
################ GENERAL IMPORT PART ################
import base64
import hashlib
#import pytest
import random
import time

import tpm2_pytss
from tpm2_pytss import *
from tpm2_pytss import TSS2_Exception
from collections import defaultdict
# Add this at top
from threading import Lock

# Global lock
persistent_handle_lock  = Lock()


# Color constants for beautiful output
RESET   = "\033[0m"
BOLD    = "\033[1m"
CYAN    = "\033[1;36m"
GREEN   = "\033[1;32m"
YELLOW  = "\033[1;33m"
MAGENTA = "\033[1;35m"
RED     = "\033[1;31m"

# -------- persistent-handle helpers ---------------------------------
PERSISTENT_RANGE_START = 0x81010000          # Owner namespace
PERSISTENT_RANGE_END   = 0x8101FFFF          # adjust if you wish

def list_persistent_handles(ctx: ESAPI) -> list[int]:
    """Return a list of all handles currently occupied in the 0x81__ range."""
    try:
        # Simple approach: just try to get all handles at once
        more_data, capability_data = ctx.get_capability(TPM2_CAP.HANDLES, 0x81000000, 255)
        
        # Extract handles from the capability data based on tpm2-pytss structure
        handles = []
        if hasattr(capability_data, 'data') and hasattr(capability_data.data, 'handles'):
            handles = list(capability_data.data.handles)
        elif hasattr(capability_data, 'handles'):
            handles = list(capability_data.handles)
        elif isinstance(capability_data, (list, tuple)):
            handles = list(capability_data)
        
        # Filter to only our range
        filtered_handles = [h for h in handles if PERSISTENT_RANGE_START <= h <= PERSISTENT_RANGE_END]
        return filtered_handles
        
    except Exception as e:
        print(f"Could not list persistent handles: {e}")
        # Return empty list if we can't query - safer than crashing
        return []

def allocate_persistent_handle(ctx: ESAPI) -> int:
    """Thread-safe: Pick the first free Owner handle; raise if NV is full."""
    with persistent_handle_lock:
        try:
            used = set(list_persistent_handles(ctx))
            print(f"Currently used persistent handles: {[hex(h) for h in used]}")
        except Exception as e:
            print(f"Warning: Could not list existing persistent handles: {e}")
            used = set()  # Assume no handles are used if we can't list them
        
        for h in range(PERSISTENT_RANGE_START, PERSISTENT_RANGE_END + 1):
            if h not in used:
                print(f"Allocated persistent handle: {hex(h)}")
                return h

        raise RuntimeError("TPM NV memory full - no free persistent handle")


def open_persistent(ctx: ESAPI, phandle: int, auth: bytes) -> ESYS_TR:
    """
    Convert a persistent handle into a transient ESYS_TR and set its authValue.
    Caller must flush_context() when done.
    """
    tr = ctx.tr_from_tpmpublic(phandle)
    if auth:
        ctx.tr_set_auth(tr, auth)
    return tr

def tpm_rsa_decrypt(ctx: ESAPI, phandle: int, auth: str, cipher: bytes) -> bytes:
    """Decrypt with the persistent key and return plaintext bytes."""
    h = open_persistent(ctx, phandle, auth.encode()[:16])
    plain = ctx.rsa_decrypt(
        h,
        cipher,
        in_scheme=TPMT_RSA_DECRYPT(
            scheme=TPM2_ALG.OAEP,
            details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
        ),
        label=None
    )
    ctx.flush_context(h)
    return bytes(plain)

def cleanup_persistent_handles(ctx: ESAPI):
    """Clean up any existing persistent handles in our range on server startup."""
    try:
        existing_handles = list_persistent_handles(ctx)
        for handle in existing_handles:
            if PERSISTENT_RANGE_START <= handle <= PERSISTENT_RANGE_END:
                try:
                    tr_handle = ctx.tr_from_tpmpublic(handle)
                    ctx.evict_control(ESYS_TR.OWNER, tr_handle, handle)
                    print(f"Cleaned up persistent handle: {hex(handle)}")
                except Exception as e:
                    print(f"Warning: Could not clean handle {hex(handle)}: {e}")
    except Exception as e:
        print(f"Warning: Could not list persistent handles during cleanup: {e}")

TMP_USERS = defaultdict(dict)
MAX_TMP_USERS = None  # Will be set by querying TPM
USER_DB = {}  # Store registered users: username -> {password, nonce, pubkey_b64, persistent_handle}

app = Flask(__name__)


def extract_rsa_public_key(tpm_context, handle):
    """Extract RSA public key modulus in base64 format"""
    try:
        # Convert persistent handle to ESYS_TR if needed
        if isinstance(handle, int):
            tr_handle = tpm_context.tr_from_tpmpublic(handle)
            pubkey_data = tpm_context.read_public(tr_handle)
        else:
            pubkey_data = tpm_context.read_public(handle)
            
        rsa_unique = pubkey_data[0].publicArea.unique.rsa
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
        MAX_TMP_USERS = max_transient_objects
        return True
    except Exception as e:
        print(f"Failed to query TPM transient limit: {e}")
        # Fallback to a conservative default
        MAX_TMP_USERS = 10
        return False


def build_rsa_key_spec(is_signing_key=False, exponent=0) -> TPM2B_PUBLIC:
    """Construct RSA key specification with appropriate attributes and scheme"""
    key_flags = TPMA_OBJECT.SENSITIVEDATAORIGIN | TPMA_OBJECT.USERWITHAUTH
    
    # Add signing or decryption capability based on key type
    if is_signing_key:
        key_flags |= TPMA_OBJECT.SIGN_ENCRYPT
        key_scheme = TPMT_RSA_SCHEME(
            scheme=TPM2_ALG.RSASSA,
            details=TPMU_ASYM_SCHEME(rsassa={"hashAlg": TPM2_ALG.SHA256})
        )
    else:
        key_flags |= TPMA_OBJECT.DECRYPT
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
                    exponent=exponent      # Keep as 0 for default exponent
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

    # Skip printing for test_connection requests
    if TmpUser != "test_connection":
        pass
    
    try:
        # Initialize TPM context
        tpm_context = ESAPI()
        
        # 1) Create TPM signing key for quote generation with entropy
        signing_template = build_rsa_key_spec(is_signing_key=True)
        
        # Add entropy to make each signing key unique
        signing_entropy = os.urandom(16)  # 16 bytes of random data
        signing_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(
                sensitive=TPMS_SENSITIVE_CREATE(
                    data=TPM2B_SENSITIVE_DATA(buffer=signing_entropy)
                )
            ),
            in_public=signing_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # 2) Generate TPM attestation quote
        quote_b64 = create_tpm_attestation_quote(tpm_context, signing_handle)
        
        # 3) Create temporary TPM key pair for client communication with entropy
        temp_template = build_rsa_key_spec(is_signing_key=False, exponent=0)  # implicit 65537
        
        # Add entropy to make each temporary key unique
        temp_entropy = os.urandom(16)  # 16 bytes of random data
        temp_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(
                sensitive=TPMS_SENSITIVE_CREATE(
                    data=TPM2B_SENSITIVE_DATA(buffer=temp_entropy)
                )
            ),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        pubkey_data = tpm_context.read_public(temp_handle)
        rsa_unique = pubkey_data[0].publicArea.unique.rsa
        
        pubkey_bytes = bytes(rsa_unique.buffer)
        public_key_b64 = base64.b64encode(pubkey_bytes).decode()

        # 4) Store user data in memory
        TMP_USERS[TmpUser]['temp_template'] = temp_template  # Store the template to recreate the key
        TMP_USERS[TmpUser]['temp_entropy'] = temp_entropy    # Store the entropy to recreate the key

        # 5) Clean up TPM handles to free up transient object space
        tpm_context.flush_context(signing_handle)
        tpm_context.flush_context(temp_handle)

        # Skip printing for test_connection requests
        if TmpUser != "test_connection":
            pass
        
        # 6) Send back the ServerHello exactly as the spec requires
        return jsonify({
            "TMPUser":        TmpUser,
            "Quote":          quote_b64,
            "TmpPublicKey":   public_key_b64,
        })

    except TSS2_Exception as e:
        if e.error == TPM2_RC.OBJECT_MEMORY:
            return "TPM transient object memory full. Please retry shortly.", 503
        else:
            print(f"Unexpected TPM error: {e}")
            return "Internal TPM error", 500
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
        # Get the temporary key template and entropy from stored user data
        temp_template = TMP_USERS[TmpUser]['temp_template']
        temp_entropy = TMP_USERS[TmpUser]['temp_entropy']
        
        # Create new TPM context and recreate the temporary key with the same entropy
        tmp_context = ESAPI()
        temp_handle, _, _, _, _ = tmp_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(
                sensitive=TPMS_SENSITIVE_CREATE(
                    data=TPM2B_SENSITIVE_DATA(buffer=temp_entropy)
                )
            ),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )
        
        # Decrypt user data
        user_bytes = base64.b64decode(encrypted_user)
        try:
            decrypted_user = tmp_context.rsa_decrypt(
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
            tmp_context.flush_context(temp_handle)
            raise
        
        # Decrypt password data
        user_pass = base64.b64decode(encrypted_password)
        try:
            decrypted_pass = tmp_context.rsa_decrypt(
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
            tmp_context.flush_context(temp_handle)
            raise
        
        # Decrypt nonce data
        user_nonce = base64.b64decode(encrypted_nonce)
        try:
            decrypted_nonce = tmp_context.rsa_decrypt(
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
            tmp_context.flush_context(temp_handle)
            raise
        
        # Clean up the temporary TPM handle
        tmp_context.flush_context(temp_handle)
        
        # Convert TPM data to bytes and decode to strings
        username = bytes(decrypted_user).decode('utf-8')
        password = bytes(decrypted_pass).decode('utf-8')
        nonce = bytes(decrypted_nonce).decode('utf-8')
        
        print(f"{CYAN}Decrypted:{RESET} User: {username} | Pass: {password[:4]}*** | Nonce: {nonce[:4]}***")
        
        # Clean up the temporary user since registration is complete
        del TMP_USERS[TmpUser]
        
        # Check if user already exists
        if username in USER_DB:
            return jsonify({"Error": "User already registered"}), 409
        
        # Create asymmetric key pair with password auth and store in TPM persistent storage
        try:
            persistent_context = ESAPI()
            
            # Create persistent key template - use exponent=0 for default (65537)
            persistent_template = build_rsa_key_spec(is_signing_key=False, exponent=0)
            
            # Create transient primary key with password authentication and entropy
            persistent_entropy = os.urandom(16)  # 16 bytes of random data
            transient_handle, _, _, _, _ = persistent_context.create_primary(
                in_sensitive=TPM2B_SENSITIVE_CREATE(
                    sensitive=TPMS_SENSITIVE_CREATE(
                        userAuth=TPM2B_AUTH(buffer=password.encode("utf-8")[:16]),
                        data=TPM2B_SENSITIVE_DATA(buffer=persistent_entropy)
                    )
                ),
                in_public=persistent_template,
                primary_handle=ESYS_TR.OWNER
            )
            
            # Try to allocate and persist the key safely
            for attempt in range(5):
                pers_handle = allocate_persistent_handle(persistent_context)
                try:
                    persistent_context.evict_control(ESYS_TR.OWNER, transient_handle, pers_handle)
                    break
                except TSS2_Exception as e:
                    if e.error == TPM2_RC.NV_DEFINED:
                        print(f"Handle {hex(pers_handle)} already defined, retrying...")
                        continue
                    elif e.error == TPM2_RC.OBJECT_MEMORY:
                        print("TPM transient memory full, backing off and retrying...")
                        time.sleep(random.uniform(0.1, 0.5))
                        continue
                    else:
                        raise
            else:
                raise RuntimeError("Failed to persist TPM key after multiple attempts")
            
            # Extract public key from the persistent handle
            pubkey_b64 = extract_rsa_public_key(persistent_context, pers_handle)
            
            # Clean up the transient handle
            persistent_context.flush_context(transient_handle)
            
        except Exception as key_error:
            print(f"Persistent key creation failed: {key_error}")
            return jsonify({"Error": "Failed to create persistent key"}), 500

        # Save authentication data and persistent handle
        USER_DB[username] = {
            "password": password,
            "nonce": nonce,
            "pubkey_b64": pubkey_b64,
            "persistent_handle": pers_handle
        }

        print(f"{GREEN}Persistent key created:{RESET} {hex(pers_handle)}")
        
        return jsonify({
            "Message": "RegisterUserSuccess",
            "FixedPublicKey": pubkey_b64
        })
        
    except Exception as e:
        print(f"Registration error: {e}")
        return jsonify({"Error": "Registration failed"}), 500


@app.route('/SecretInfo', methods=['GET'])
def SecretInfo():
    """Decrypt the secret data sent by the client."""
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
        
        # Get the persistent handle and password from user data
        user_data = USER_DB[user]
        pers_handle = user_data.get("persistent_handle")
        password = user_data.get("password")
        
        # Access the persistent key directly
        try:
            tmp_context = ESAPI()
            tr_handle = tmp_context.tr_from_tpmpublic(pers_handle)
            tmp_context.tr_set_auth(tr_handle, password.encode('utf-8')[:16])
            
            plain = tmp_context.rsa_decrypt(
                tr_handle,
                cipher,
                in_scheme=TPMT_RSA_DECRYPT(
                    scheme=TPM2_ALG.OAEP,
                    details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
                ),
                label=None
            )
                    
        except Exception as tmp_error:
            print(f"TPM decryption failed: {tmp_error}")
            return Response(status=204)
        
        secret_data = bytes(plain).decode('utf-8')
        print(f"{MAGENTA}Secret decrypted:{RESET} {secret_data}")
        
        # Store the secret data in the database
        if "secret_data" not in user_data:
            user_data["secret_data"] = []
        user_data["secret_data"].append(secret_data)
        return jsonify({"Message": "DataReceived"})
        
    except Exception as e:
        print(f"Decryption error for user {user}: {e}")
        return Response(status=204) 


@app.route('/ForgotKey', methods=['GET'])
def ForgotKey():
    """Recover a user's fixed public key after it was lost on the client."""
    tmp_user = request.args.get("TmpUser")
    enc_user_b64 = request.args.get("EncUser")
    enc_pass_b64 = request.args.get("EncPass")

    if not tmp_user or not enc_user_b64 or not enc_pass_b64:
        return jsonify({"Error": "Missing parameters"}), 400
    if tmp_user not in TMP_USERS:
        return jsonify({"Error": "Unknown TmpUser"}), 400

    # Get the temporary key template and entropy from stored user data
    temp_template = TMP_USERS[tmp_user]["temp_template"]
    temp_entropy = TMP_USERS[tmp_user]["temp_entropy"]
    try:
        # Create new TPM context and recreate the temporary key with the same entropy
        tpm_context = ESAPI()
        temp_handle, _, _, _, _ = tpm_context.create_primary(
            in_sensitive=TPM2B_SENSITIVE_CREATE(
                sensitive=TPMS_SENSITIVE_CREATE(
                    data=TPM2B_SENSITIVE_DATA(buffer=temp_entropy)
                )
            ),
            in_public=temp_template,
            primary_handle=ESYS_TR.OWNER
        )

        # Decrypt username using the temporary key's private key
        plain_user = tpm_context.rsa_decrypt(
            temp_handle,
            base64.b64decode(enc_user_b64),
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        # Decrypt password using the temporary key's private key
        plain_pass = tpm_context.rsa_decrypt(
            temp_handle,
            base64.b64decode(enc_pass_b64),
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        tpm_context.flush_context(temp_handle)
    except Exception as e:
        print("ForgotKey decrypt failed:", e)
        return jsonify({"Error": "Decrypt failed"}), 400

    username = bytes(plain_user).decode()
    password = bytes(plain_pass).decode()

    # Find the matching user and compare the stored password
    record = USER_DB.get(username)
    if record is None:
        return jsonify({"Error": "Unknown user"}), 404
    if record["password"] != password:
        return jsonify({"Error": "Bad credentials"}), 403

    print(f"{YELLOW}Key recovered for:{RESET} {username}")
    del TMP_USERS[tmp_user]

    # Send RegisterUserSuccess with the fixed public key stored in non-volatile memory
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
            # keep only the *last* value each user sent
            values.append(float(vals[-1]))
    if not values:
        return 0, None
    return len(values), sum(values) / len(values)


@app.route('/GetResult', methods=['GET'])
def GetResult():
    """client asks for the MPC outcome."""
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
        tmp_context = ESAPI()
        
        pers_handle = record.get("persistent_handle")
        password = record.get("password")
        
        tr_handle = tmp_context.tr_from_tpmpublic(pers_handle)
        tmp_context.tr_set_auth(tr_handle, password.encode('utf-8')[:16])

        plain = tmp_context.rsa_decrypt(
            tr_handle,
            cipher,
            in_scheme=TPMT_RSA_DECRYPT(
                scheme=TPM2_ALG.OAEP,
                details=TPMU_ASYM_SCHEME(oaep={"hashAlg": TPM2_ALG.SHA256})
            ),
            label=None
        )
        supplied_password = bytes(plain).decode("utf-8")
                
    except Exception as e:
        print("Password decryption failed:", e)
        return jsonify({"Error": "Decrypt failed"}), 400

    # 2  Verify password
    if supplied_password != record["password"]:
        return jsonify({"Error": "Bad credentials"}), 403

    print(f"   User: {user} | Password verified")

    # 3  Compute the MPC outcome
    num_participants, avg = compute_mpc_result()

    print(f"   Participants: {num_participants} | Average: {avg}")

    return jsonify({
        "NumParticipants": num_participants,
        "Result": avg          # may be null if no data yet
    })


if __name__ == '__main__':
    
    # Initialize TPM transient limit before starting server
    if not get_tpm_transient_limit():
        print("Warning: Using fallback TPM transient limit of 10")
    
    # Clean up any existing persistent handles from previous runs
    try:
        cleanup_ctx = ESAPI()
        cleanup_persistent_handles(cleanup_ctx)
        print("Persistent handle cleanup completed")
    except Exception as e:
        print(f"Warning: Could not perform startup cleanup: {e}")
    
    print(f"\n{YELLOW}Starting server on port 5000...{RESET}\n")
    print("new")
    app.run(host='0.0.0.0', port=5000)