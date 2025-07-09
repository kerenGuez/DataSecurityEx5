import requests
import base64
import json
import uuid
import random
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

RESET   = "\033[0m"
BOLD    = "\033[1m"
CYAN    = "\033[1;36m"
GREEN   = "\033[1;32m"
YELLOW  = "\033[1;33m"
MAGENTA = "\033[1;35m"
RED     = "\033[1;31m"

SERVER_URL = 'http://127.0.0.1:6000'

def check_server_connectivity():
    """Check if the server is running and accessible."""
    try:
        resp = requests.get(f"{SERVER_URL}/ClientHello", params={"TmpUser": "test_connection"}, timeout=5)
        return True
    except requests.exceptions.ConnectionError:
        print(f"ERROR: Cannot connect to server at {SERVER_URL}")
        print("   Make sure the server is running on the correct port!")
        return False
    except requests.exceptions.Timeout:
        print(f"ERROR: Server at {SERVER_URL} is not responding (timeout)")
        return False
    except Exception as e:
        print(f"ERROR: Unexpected error connecting to server: {e}")
        return False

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
    """The client sends a temporary username that will be used for initial identification."""
    resp = requests.get(f"{SERVER_URL}/ClientHello", params={"TmpUser": tmp_user})
    resp.raise_for_status()
    return resp.json()

def server_hello_verification(data, tmp_user: str):
    """Response to the client's ClientHello message. The server response contains the temporary public key along with a quote."""
    assert data["TMPUser"] == tmp_user     # verify ServerHello response with TMPUser echo

    tmp_public_key_bytes = base64.b64decode(data["TmpPublicKey"])
        
    modulus = int.from_bytes(tmp_public_key_bytes, byteorder='big')
    exponent = 65537  
    
    rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
    tmp_public_key = rsa_public_numbers.public_key()
    quote_b64 = data["Quote"]
    
    return tmp_public_key, quote_b64

def register_user(tmp_user: str, tmp_public_key, username: str, password: str, nonce: str):
    """A message used to register a new user in the system. Each registration includes a nonce to prevent replay attacks."""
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
    """Message confirming successful user registration and sending the public key to the client."""
    if "Error" in resp_data:
        print(f"Registration failed: {resp_data['Error']}")
        return None
    
    if "FixedPublicKey" not in resp_data:
        print("Error: Server did not return FixedPublicKey")
        return None
    
    pubkey_b64 = resp_data["FixedPublicKey"]
    
    pubkey_bytes = base64.b64decode(pubkey_b64)
    modulus = int.from_bytes(pubkey_bytes, byteorder='big')
    exponent = 65537 
    
    rsa_public_numbers = RSAPublicNumbers(e=exponent, n=modulus)
    pers_pubkey = rsa_public_numbers.public_key()
    
    return pers_pubkey

def secret_info(username: str, pers_pubkey, secret_data: bytes):
    """A message allowing the user to send their secret data, encrypted using the fixed public key."""
    enc_secret = rsa_oaep_b64(pers_pubkey, secret_data)
    
    # Send SecretInfo with username and encrypted data
    params_si = {
        "User": username,
        "EncData": enc_secret
    }
    resp = requests.get(f"{SERVER_URL}/SecretInfo", params=params_si)
    resp.raise_for_status()
    return resp.json()


def forgot_key(username: str, password: str):
    """
    A message that the client can send if it has crashed or lost its public key, allowing it to recover the key.
    Note: Before sending this message, the client must rerun the ServerHello-ClientHello exchange to obtain a new temporary public key.
    """
    # Step 1: Run new ClientHello-ServerHello exchange to get new temporary key
    new_tmp_user = generate_tmp_user()
    hello_data = client_hello(new_tmp_user)
    new_tmp_public_key, _ = server_hello_verification(hello_data, new_tmp_user)
    
    # Step 2: Send ForgotKey using the new temporary key
    params = {
        "TmpUser":  new_tmp_user,
        "EncUser":  rsa_oaep_b64(new_tmp_public_key, username.encode()),
        "EncPass":  rsa_oaep_b64(new_tmp_public_key, password.encode()),
    }
    r = requests.get(f"{SERVER_URL}/ForgotKey", params=params)
    r.raise_for_status()
    return r.json()

def get_result(username: str, password: str, persistent_pubkey):
    """A request to receive the result of the multi-party computation."""
    enc_pass = rsa_oaep_b64(persistent_pubkey, password.encode())

    params = {
        "User":    username,
        "EncPass": enc_pass,
    }
    r = requests.get(f"{SERVER_URL}/GetResult", params=params)
    r.raise_for_status()
    answer = r.json()
    return answer


if __name__ == '__main__':
    # Check server connectivity first
    print(f"\nChecking server connectivity at {SERVER_URL}...")
    if not check_server_connectivity():
        print("Server is not accessible!")
        exit(1)
    print("Server is accessible!\n")
    
    # Generate unique temporary username for this session
    TMP_USER = generate_tmp_user()
    
    # Step 1: ClientHello
    data = client_hello(TMP_USER)
    print(f"{CYAN}[1. ClientHello] -> Server{RESET}")
    print(f"   TmpUser: {TMP_USER}")
    
    # Step 2: ServerHello verification 
    tmp_public_key, quote_b64 = server_hello_verification(data, TMP_USER)
    print(f"\n{GREEN}[2. ServerHello] TPM Quote & TMPUser & TmpPublicKey Received{RESET}")
    print(f"   Quote: {quote_b64[:24]}...")
    print(f"   TMPUser: {data['TMPUser']}")
    print(f"   TmpPublicKey: {data['TmpPublicKey'][:24]}...")
    
    unique_username = f"user_{uuid.uuid4().hex[:8]}"
    unique_password = f"pass_{uuid.uuid4().hex[:8]}"
    random_nonce = str(uuid.uuid4().int)[:8]
    print(f"\nGenerated: Username: {unique_username} | Password: {unique_password[:4]}*** | Nonce: {random_nonce[:4]}***")

    # Step 3: RegisterUser 
    resp2_data = register_user(TMP_USER, tmp_public_key, unique_username, unique_password, random_nonce)
    print(f"{CYAN}[3. RegisterUser] -> Server{RESET}")
    print(f"   Encrypted: Username + Password + Nonce")
    
    # Step 4: RegisterUserSuccess handling 
    pers_pubkey = register_user_success_handling(resp2_data)
    if pers_pubkey is None:
        exit(1)
    print(f"\n{GREEN}[4. RegisterUserSuccess] Fixed TPM Key Created{RESET}")
    print(f"   FixedPubKey: {resp2_data['FixedPublicKey'][:24]}...")
    
    # Step 5: SecretInfo 
    secret_plain = str(random.randint(10, 100)).encode() 
    resp3_data = secret_info(unique_username, pers_pubkey, secret_plain)
    print(f"\n{CYAN}[5. SecretInfo] -> Server{RESET}")
    print(f"   SecretData: {secret_plain.decode()} (encrypted with FixedKey)")
    # Step 6: DataReceived handling 
    print(f"\n{GREEN}[6. DataReceived] Secret stored in TPM{RESET}")
    
    # Step 7: ForgotKey (simulate key recovery) 
    print(f"\n{YELLOW}[7. ForgotKey] Testing Key Recovery{RESET}")
    forgot_resp = forgot_key(unique_username, unique_password)
    print(f"\n{GREEN}[7. ForgotKey] Key Recovered Successfully{RESET}")
    print(f"   RecoveredKey: {forgot_resp['FixedPublicKey'][:24]}...")

    # Step 8: GetResult 
    print(f"\n{MAGENTA}[8. GetResult] -> Server{RESET}")
    print(f"   Requesting MPC computation result...")
    answer = get_result(unique_username, unique_password, pers_pubkey)
    
    # Step 9: ComputationResult
    print(f"\n{MAGENTA}[9. ComputationResult] MPC Complete{RESET}")
    print(f"   Participants: {answer['NumParticipants']}")
    print(f"   Average: {answer['Result']}")
    print(f"\n{BOLD}TPM Protocol Execution Complete!{RESET}")
    