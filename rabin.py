
import secrets
import time

def miller_rabin(n, k=20):
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    d = n - 1
    s = 0

    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = pow(x, 2, n)

            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits=512):
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1

        if miller_rabin(n):
            return n


def main():
    bits = 512
    start = time.time()

    prime = generate_prime(bits)

    print("Generated prime:", prime)
    print("Bit length:", prime.bit_length())
    print("Execution time:", round(time.time() - start, 4), "seconds")
    print("Prime verification:", miller_rabin(prime, 50))


if __name__ == "__main__":
    main()
