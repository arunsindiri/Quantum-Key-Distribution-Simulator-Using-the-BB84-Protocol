import argparse
import base64
import json
import random
import socket
from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator


HOST = "0.0.0.0"
PORT = 5000
EAVESDROP_THRESHOLD = 0.15


@dataclass
class BB84Session:
    """Stores values computed during the BB84 exchange."""

    prep_bits: str
    prep_bases: str
    bob_bases: str
    measured_bits: str
    sifted_indices: List[int]
    sifted_key: str


def send_json(sock_file, payload: Dict) -> None:
    """Send one JSON message as a single newline-delimited frame."""
    sock_file.write((json.dumps(payload) + "\n").encode("utf-8"))
    sock_file.flush()


def recv_json(sock_file) -> Dict:
    """Read one newline-delimited JSON message."""
    raw = sock_file.readline()
    if not raw:
        raise ConnectionError("Connection closed by peer.")
    return json.loads(raw.decode("utf-8").strip())


def validate_binary_string(value: str, field: str) -> None:
    if not isinstance(value, str) or any(bit not in "01" for bit in value):
        raise ValueError(f"Invalid binary string for '{field}'.")


def validate_basis_string(value: str, field: str) -> None:
    if not isinstance(value, str) or any(basis not in "+x" for basis in value):
        raise ValueError(f"Invalid basis string for '{field}'.")


def random_bases(length: int) -> str:
    """Generate Bob's random basis choices ('+' or 'x')."""
    return "".join(random.choice("+x") for _ in range(length))


def measure_qubits(prep_bits: str, prep_bases: str, bob_bases: str) -> str:
    """Simulate BB84 measurements using a single Qiskit circuit and Aer simulator."""
    num_qubits = len(prep_bits)
    circuit = QuantumCircuit(num_qubits, num_qubits)

    for i in range(num_qubits):
        # Prepare Alice's encoded state.
        if prep_bits[i] == "1":
            circuit.x(i)
        if prep_bases[i] == "x":
            circuit.h(i)

        # Rotate into Bob's measurement basis before measuring in Z.
        if bob_bases[i] == "x":
            circuit.h(i)

        circuit.measure(i, i)

    simulator = AerSimulator()
    # Running the circuit directly avoids backend coupling-map limits for larger qubit counts.
    result = simulator.run(circuit, shots=1, memory=True).result()

    # Qiskit memory ordering is high->low qubit, so reverse for index-aligned bits.
    measured = result.get_memory(circuit)[0][::-1]
    return measured


def sift_key(alice_bases: str, bob_bases: str, measured_bits: str) -> Tuple[List[int], str]:
    """Keep only measurements where Alice and Bob selected the same basis."""
    indices = [i for i, (a, b) in enumerate(zip(alice_bases, bob_bases)) if a == b]
    key = "".join(measured_bits[i] for i in indices)
    return indices, key


def calculate_qber(sifted_key: str, sample_indices: Sequence[int], alice_sample_bits: str) -> Tuple[int, float]:
    """Compute errors and estimated QBER over sample positions chosen by Alice."""
    if len(sample_indices) != len(alice_sample_bits):
        raise ValueError("Sample indices and Alice sample bits length mismatch.")

    errors = 0
    for idx, alice_bit in zip(sample_indices, alice_sample_bits):
        if idx < 0 or idx >= len(sifted_key):
            raise ValueError(f"Sample index {idx} out of range.")
        if sifted_key[idx] != alice_bit:
            errors += 1

    qber = (errors / len(sample_indices)) if sample_indices else 0.0
    return errors, qber


def bits_to_bytes(bits: str) -> bytes:
    """Pack a bit string into bytes, padding the final byte on the right if needed."""
    if not bits:
        raise ValueError("Shared key is empty.")

    padded_len = ((len(bits) + 7) // 8) * 8
    padded_bits = bits.ljust(padded_len, "0")
    return bytes(int(padded_bits[i : i + 8], 2) for i in range(0, padded_len, 8))


def xor_decrypt(ciphertext: bytes, key_bits: str) -> str:
    """Decrypt ciphertext using repeating-key XOR derived from the sifted key bits."""
    key_bytes = bits_to_bytes(key_bits)
    plaintext = bytes(c ^ key_bytes[i % len(key_bytes)] for i, c in enumerate(ciphertext))
    return plaintext.decode("utf-8", errors="replace")


def decode_ciphertext(packet: Dict) -> bytes:
    """Decode ciphertext from JSON payload in hex or base64 format."""
    data = packet.get("ciphertext", "")
    fmt = packet.get("format", "hex")

    if not isinstance(data, str):
        raise ValueError("'ciphertext' must be a string.")

    if fmt == "hex":
        return bytes.fromhex(data)
    if fmt == "base64":
        return base64.b64decode(data)

    raise ValueError("Unsupported ciphertext format. Use 'hex' or 'base64'.")


def run_bb84(sock_file) -> str:
    """Execute BB84 steps and return a validated shared key."""
    print("\nRunning BB84 protocol...")

    qubit_packet = recv_json(sock_file)
    if qubit_packet.get("type") != "qubits":
        raise ValueError("Expected packet type 'qubits'.")

    prep_bits = qubit_packet.get("prep_bits", "")
    prep_bases = qubit_packet.get("prep_bases", "")

    validate_binary_string(prep_bits, "prep_bits")
    validate_basis_string(prep_bases, "prep_bases")

    if len(prep_bits) != len(prep_bases):
        raise ValueError("prep_bits and prep_bases must have the same length.")
    if len(prep_bits) == 0:
        raise ValueError("No qubits received.")

    bob_bases = random_bases(len(prep_bits))
    measured_bits = measure_qubits(prep_bits, prep_bases, bob_bases)

    send_json(sock_file, {"type": "bob_bases", "bases": bob_bases})

    alice_basis_packet = recv_json(sock_file)
    if alice_basis_packet.get("type") != "alice_bases":
        raise ValueError("Expected packet type 'alice_bases'.")

    alice_bases = alice_basis_packet.get("bases", "")
    validate_basis_string(alice_bases, "bases")
    if len(alice_bases) != len(bob_bases):
        raise ValueError("Alice bases length mismatch.")

    sifted_indices, sifted_key = sift_key(alice_bases, bob_bases, measured_bits)
    if not sifted_key:
        raise ValueError("No matching bases. Cannot establish key.")

    send_json(sock_file, {"type": "sifted_size", "size": len(sifted_key)})

    sample_packet = recv_json(sock_file)
    if sample_packet.get("type") != "sample_check":
        raise ValueError("Expected packet type 'sample_check'.")

    sample_indices = sample_packet.get("indices", [])
    alice_sample_bits = sample_packet.get("bits", "")

    if not isinstance(sample_indices, list) or any(not isinstance(i, int) for i in sample_indices):
        raise ValueError("'indices' must be a list of integers.")
    validate_binary_string(alice_sample_bits, "bits")

    errors, qber = calculate_qber(sifted_key, sample_indices, alice_sample_bits)
    print(f"QBER estimate: {qber:.2%} ({errors}/{len(sample_indices)} sample errors)")

    if qber > EAVESDROP_THRESHOLD:
        send_json(sock_file, {"type": "qber_result", "qber": qber, "status": "abort"})
        print("Warning: Eavesdropping detected. Communication aborted.")
        raise RuntimeError("Aborted due to high QBER.")

    if qber > 0:
        print("Possible Eve detected during transmission.")

    sample_set = set(sample_indices)
    shared_key = "".join(bit for i, bit in enumerate(sifted_key) if i not in sample_set)
    if not shared_key:
        raise ValueError("No key bits remain after sample removal.")

    send_json(sock_file, {"type": "qber_result", "qber": qber, "status": "ok"})
    print("\nShared key established.")
    return shared_key


def receive_and_decrypt_message(sock_file, shared_key: str) -> None:
    message_packet = recv_json(sock_file)
    if message_packet.get("type") != "encrypted_message":
        raise ValueError("Expected packet type 'encrypted_message'.")

    ciphertext = decode_ciphertext(message_packet)
    plaintext = xor_decrypt(ciphertext, shared_key)

    print("\nEncrypted message received.")
    print("\nDecrypted message from Alice:")
    print(plaintext)


def start_bob_server(host: str = HOST, port: int = PORT) -> None:
    """Start Bob's TCP server and handle one Alice session."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((host, port))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (10013, 10048):
                raise OSError(
                    f"Cannot bind to {host}:{port}. "
                    "On this machine the port is reserved or already in use. "
                    "Either free port 5000 or run with --port <free_port> and use the same port on Alice."
                ) from exc
            raise
        server.listen(1)

        print(f"Bob server listening on {host}:{port}")
        print("Waiting for Alice to connect...")

        conn, addr = server.accept()
        with conn:
            print(f"Alice connected from {addr[0]}:{addr[1]}...")
            sock_file = conn.makefile("rwb")
            try:
                shared_key = run_bb84(sock_file)
                receive_and_decrypt_message(sock_file, shared_key)
            except Exception as exc:
                send_json(sock_file, {"type": "error", "message": str(exc)})
                print(f"Error: {exc}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bob server for BB84 QKD simulation.")
    parser.add_argument("--host", default=HOST, help=f"Host/IP to bind (default: {HOST})")
    parser.add_argument("--port", type=int, default=PORT, help=f"TCP port to bind (default: {PORT})")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    start_bob_server(host=args.host, port=args.port)


