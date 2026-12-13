
"""Manage our firewall rules and sets using nftables

This module is responsible for loading guard.nft
and updating the firewall sets during runtime
"""



import ipaddress  # Validate IPv4 addresses
import json       # Parse the output returned by nft
import os         # Check if the program runs as root
import subprocess # Execute nft commands from Python
from pathlib import Path  # Handle file paths



# Locate guard.nft in the same directory as firewall.py
GUARD_FILE = Path(__file__).parent / "guard.nft"

# The firewall table managed by our program
TABLE = "inet guard"


class FirewallError(Exception):
  """Custom exception for firewall-related errors

    Raised when:
    - The program is not running as root
    - The nft command is not installed
    - An nft command fails
    - An invalid IP address or configuration is provided
    """





def _nft(args: list[str], script: str | None = None) -> str:

    """Run an nft command and return its output

    args: Command arguments passed to nft
    script: Optional nft commands provided as input
    Raises FirewallError if the command cannot be executed
    or returns an error
    """

    # Check that the program runs as root
    # Our program requires root privileges to manage the firewall
    if os.geteuid() != 0:
        raise FirewallError(
            "Firewall changes need root: sudo .venv/bin/python main.py"
        )

    try:
        # Run nft as a separate process without using a shell
        # Pass the optional script through standard input (stdin)
        # Capture both standard output (stdout) and errors (stderr)
        result = subprocess.run(
            ["nft", *args],
            input=script,
            capture_output=True,
            text=True
        )

    except FileNotFoundError:

        # The operating system could not find the nft executable
        raise FirewallError("nft is not installed: sudo apt install nftables")

    # A non-zero exit code means nft reported a failure
    # Include its error message in our custom exception
    if result.returncode != 0:
        raise FirewallError(f"nft failed: {result.stderr.strip()}")

    # The command succeeded - Return its standard output
    return result.stdout







def _run(script: str) -> None:
    """Apply multiple nft commands as one atomic operation
    Either all changes succeed or none are applied
    """

    # -f tells nft to read commands from a file
    # - tells nft to read from stdin instead of a physical file
    _nft(["-f", "-"], script)






def _ipv4(ip: str) -> str:
    """Validate and return a valid IPv4 address
    Prevent invalid addresses or unexpected text from being inserted into nft commands
    """

    try:
        # Convert the string into an IPv4Address object
        # Convert it back to a validated string
        return str(ipaddress.IPv4Address(ip))

    except ValueError:
        # Reject the input if it is not a valid IPv4 address
        raise FirewallError(f"not an IPv4 address: {ip!r}")








def load(config: dict) -> None:

    """Load our firewall rules using values from config.yaml
    Rebuild the guard table from scratch, including
    its sets, chain and rules
    """

    # Validate every administrator IP before loading the rules
    admins = [_ipv4(ip) for ip in config["admin_ips"]]

    # Prevent loading a configuration that would leave
    # the dashboard inaccessible to all administrators
    if not admins:
        raise FirewallError(
            "admin_ips is empty: nobody could open the dashboard"
        )

    # Convert configuration values into nft variable definitions
    # These variables are referenced in guard.nft using $
    defines = (
        f"define SSH_PORT = {int(config['ssh_port'])}\n"
        f"define DASHBOARD_PORT = {int(config['dashboard_port'])}\n"
        f"define ADMIN_IPS = {{ {', '.join(admins)} }}\n"
    )

    # Read the firewall rules from guard.nft
    # Place the variable definitions before the rules
    # Apply everything together as one atomic operation
    _run(defines + GUARD_FILE.read_text())








def set_hide(on: bool, ssh_port: int) -> None:

    """Enable or disable SSH hiding by updating the hidden_ports set"""

    # Always clear the set first to remove any previous port
    script = f"flush set {TABLE} hidden_ports\n"

    # When Hide is enabled, add the SSH port to the set
    # When disabled, leave the set empty
    if on:
        script += f"add element {TABLE} hidden_ports {{ {int(ssh_port)} }}\n"

    # Apply all changes together as one atomic operation
    _run(script)











def _put(set_name: str, ip: str, seconds: int) -> None:
    """Add an IPv4 address to a set for a limited time
    If the IP already exists, restart its expiration timer
    Used by both block() and allow_ssh()
    """

     # Validate the IPv4 address before using it in nft commands
    ip = _ipv4(ip)

    # Apply all three commands together as one atomic operation
    _run(
        # Make sure the IP exists so the delete command cannot
        # fail because the IP is missing
        f"add element {TABLE} {set_name} {{ {ip} }}\n"

        # Remove the existing IP and its old expiration timer
        f"delete element {TABLE} {set_name} {{ {ip} }}\n"

        # Add the IP again with a fresh expiration timer
        f"add element {TABLE} {set_name} {{ {ip} timeout {int(seconds)}s }}\n"
    )









def allow_ssh(ip: str, seconds: int) -> None:
    """Temporarily allow an IP to access SSH after a valid knock"""

    # Add the IP to the knocked set
    # The kernel removes it automatically after the timeout
    _put("knocked", ip, seconds)








def block(ip: str, seconds: int) -> None:
    """Block all incoming IPv4 traffic from an IP for a limited time"""

    # Add the IP to the blocked set
    # The kernel removes it automatically after the timeout
    _put("blocked", ip, seconds)









def unblock(ip: str) -> None:
    """Remove an IP from the blocked set before its timeout expires"""

    # Validate the IPv4 address
    ip = _ipv4(ip)

    # Make sure the IP exists before deleting it
    # This avoids an error if the IP is already unblocked
    # Apply both commands together as one atomic operation
    _run(
        f"add element {TABLE} blocked {{ {ip} }}\n"
        f"delete element {TABLE} blocked {{ {ip} }}\n"
    )








def list_blocks() -> dict[str, int]:
    """Return all currently blocked IPs and their remaining time"""

    # Request the contents of the blocked set in JSON format
    # Convert the JSON output into a Python dictionary
    data = json.loads(_nft(["-j", "list", "set", "inet", "guard", "blocked"]))

    # Store each blocked IP and its remaining time
    blocks = {}

    # Iterate over the objects returned by nft
    for item in data["nftables"]:

        # Extract the elements of the set
        # Skip objects without a set or without elements
        for element in item.get("set", {}).get("elem", []):

            # IPs with a timeout are represented as dictionaries
            if isinstance(element, dict):

                # Use the IP as the key and its remaining time as the value
                # Default to 0 if the expiration field is missing
                blocks[element["elem"]["val"]] = element["elem"].get("expires", 0)

            else:
                # Handle plain IP addresses without expiration information.
                blocks[element] = 0

    # Return the dictionary of blocked IPs and their remaining time.
    return blocks