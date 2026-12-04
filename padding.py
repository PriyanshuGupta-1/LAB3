from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

BLOCK_SIZE = 16


def pkcs7_pad(data):
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len


def valid_padding(data):
    if not data:
        return False

    pad_len = data[-1]

    if pad_len < 1 or pad_len > BLOCK_SIZE:
        return False

    return data[-pad_len:] == bytes([pad_len]) * pad_len


def encrypt_message(key, plaintext):
    iv = get_random_bytes(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pkcs7_pad(plaintext))
    return iv + ciphertext


def create_padding_oracle(key):
    query_count = [0]

    def oracle(data):
        query_count[0] += 1

        if len(data) < 32 or len(data) % BLOCK_SIZE != 0:
            return False

        iv = data[:BLOCK_SIZE]
        ciphertext = data[BLOCK_SIZE:]

        cipher = AES.new(key, AES.MODE_CBC, iv)
        plaintext = cipher.decrypt(ciphertext)

        return valid_padding(plaintext)

    return oracle, query_count


def recover_block(target, previous, oracle):
    intermediate = [0] * BLOCK_SIZE
    plaintext = bytearray(BLOCK_SIZE)
    crafted = bytearray(BLOCK_SIZE)

    for pad_len in range(1, BLOCK_SIZE + 1):
        idx = BLOCK_SIZE - pad_len

        for j in range(idx + 1, BLOCK_SIZE):
            crafted[j] = intermediate[j] ^ pad_len

        found = False

        for guess in range(256):
            crafted[idx] = guess
            test = bytes(crafted) + target

            if oracle(test):
                if pad_len == 1:
                    check = bytearray(crafted)
                    check[idx - 1] ^= 1

                    if not oracle(bytes(check) + target):
                        continue

                intermediate[idx] = guess ^ pad_len
                plaintext[idx] = intermediate[idx] ^ previous[idx]
                found = True
                break

        if not found:
            raise RuntimeError("Unable to recover plaintext byte")

    return bytes(plaintext)


def padding_oracle_attack(data, oracle):
    blocks = [
        data[i:i + BLOCK_SIZE]
        for i in range(0, len(data), BLOCK_SIZE)
    ]

    if len(blocks) < 2:
        raise ValueError("Invalid ciphertext")

    recovered = bytearray()

    for i in range(1, len(blocks)):
        recovered.extend(
            recover_block(blocks[i], blocks[i - 1], oracle)
        )

    pad_len = recovered[-1]

    if not 1 <= pad_len <= BLOCK_SIZE:
        raise ValueError("Invalid recovered padding")

    if recovered[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Inconsistent padding")

    return bytes(recovered[:-pad_len])


def main():
    key = get_random_bytes(32)

    message = (
        b"This is a secret message encrypted for demonstrating "
        b"the Padding Oracle Attack."
    )

    encrypted = encrypt_message(key, message)
    oracle, query_count = create_padding_oracle(key)

    iv = encrypted[:BLOCK_SIZE]
    ciphertext = encrypted[BLOCK_SIZE:]

    blocks = [
        ciphertext[i:i + BLOCK_SIZE]
        for i in range(0, len(ciphertext), BLOCK_SIZE)
    ]

    print("IV:", iv.hex())

    for i, block in enumerate(blocks, start=1):
        print(f"Block {i}: {block.hex()}")

    recovered = bytearray()
    previous = iv

    for i, block in enumerate(blocks, start=1):
        plaintext_block = recover_block(block, previous, oracle)
        recovered.extend(plaintext_block)
        print(f"Plaintext Block {i}:", plaintext_block)
        previous = block

    pad_len = recovered[-1]
    final_plaintext = bytes(recovered[:-pad_len])

    print("\nRecovered plaintext:", final_plaintext.decode("utf-8"))
    print("Total oracle queries:", query_count[0])


if __name__ == "__main__":
    main()