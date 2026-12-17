
import argparse
import math
import os
import secrets
import socket
import time
from pathlib import Path

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey



# Get the directory containing this Python file
HERE = Path(__file__).parent

# Store private keys locally on the admin's computer
KEYS_DIR = HERE / "keys"

# Store public keys that will be copied to the server
PUBLIC_DIR = HERE / "admin_keys"       









def new_key(name: str) -> None:
    """Generate and save an Ed25519 key pair for an admin"""

    # Generate a new private key
    key = Ed25519PrivateKey.generate()

    # Create both key directories if they do not already exist
    KEYS_DIR.mkdir(exist_ok=True)
    PUBLIC_DIR.mkdir(exist_ok=True)

    # Build the private key file path using the admin's name.
    private_path = KEYS_DIR / f"{name}.key"

    # Prevent accidentally overwriting an existing private key.
    if private_path.exists():
        raise SystemExit(f"{private_path} already exists; delete it first to make a new one")

    # Convert the private key into bytes for storage
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,         # Text-based encoding using Base64
        serialization.PrivateFormat.PKCS8,  # Standard private key structure
        serialization.NoEncryption()        # Store without password encryption
)
    
    # Create a new private key file for writing
    # O_EXCL prevents overwriting an existing file
    # On Linux, 0o600 grants read and write access only to the owner
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)

    # Wrap the file descriptor in a binary file object
    # The 'with' statement automatically closes the file after writing
    with os.fdopen(fd, "wb") as f:
        f.write(private_pem)

    # Derive the public key from the private key
    # and convert it into PEM-encoded bytes
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Save the public key in the admin_keys directory
    (PUBLIC_DIR / f"{name}.pub").write_bytes(public_pem)

    # Tell the admin where both keys were saved
    print(f"wrote {private_path} (keep it here) and {PUBLIC_DIR / f'{name}.pub'} (copy to the server)")









def build_knock(name: str, my_ip: str, key: Ed25519PrivateKey, now: float) -> bytes:
    """Build a signed knock message for the server"""

    # Generate a random 128-bit nonce to prevent replay attacks
    nonce = secrets.token_hex(16)

    # Convert seconds to whole milliseconds
    # Round down to avoid creating a future timestamp
    millis = math.floor(now * 1000)

    # Combine the admin name, IP address, timestamp and nonce
    # Keep exactly three digits for milliseconds and encode the message as bytes
    message = f"{name}|{my_ip}|{millis // 1000}.{millis % 1000:03d}|{nonce}".encode()

    # Sign the message with the private key and append the 64-byte signature
    return message + key.sign(message)











def my_address(server: str, port: int) -> str:
    """Return the local IP address used to reach the server"""

    # Create a temporary IPv4 UDP socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:

        # Let the operating system select the route and local IP address
        # UDP connect does not send a packet to the server
        s.connect((server, port))

        # Return only the local IP address from the (IP, port) tuple
        return s.getsockname()[0]






def knock(name: str, server: str, port: int) -> None:
    """Load the admin's private key and send a signed UDP knock"""

    # Load the private key from its PEM file
    key = serialization.load_pem_private_key(
        (KEYS_DIR / f"{name}.key").read_bytes(),
        password=None
    )

    # Get the local IP address used to reach the server
    my_ip = my_address(server, port)

    # Create an IPv4 UDP socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:

        # Build the signed knock and send it to the server
        s.sendto(build_knock(name, my_ip, key, time.time()), (server, port))

    # Inform the admin that the knock was sent
    print(f"knock sent to {server}:{port} as {name} from {my_ip}; connect with SSH now")









def main(argv=None) -> None:
    """Parse command-line arguments and run the requested action"""

    # Create a parser for command-line arguments
    parser = argparse.ArgumentParser(
        description="Signed one-time knock (Hide mode)"
    )

    # Optional argument for generating a new admin key pair
    parser.add_argument("--new-key", metavar="NAME",
                        help="make a key pair for admin NAME")

    # Admin name and server address used when sending a knock
    # Both are optional because key generation does not require them
    parser.add_argument("name", nargs="?",
                        help="your admin name (keys/NAME.key)")
    parser.add_argument("server", nargs="?",
                        help="the protected machine, e.g. 192.168.56.10")

    # Parse the command-line arguments
    args = parser.parse_args(argv)

    # Generate a new key pair if requested
    if args.new_key:
        new_key(args.new_key)

    # Send a knock if both the admin name and server address are provided
    elif args.name and args.server:

        # Read the UDP knock port from the configuration file
        with open(HERE / "config.yaml") as f:
            port = yaml.safe_load(f)["knock"]["udp_port"]

        knock(args.name, args.server, port)

    # Display an error if the required arguments are missing
    else:
        parser.error("give NAME and SERVER, or --new-key NAME")


# Run main only when this file is executed directly
if __name__ == "__main__":
    main()