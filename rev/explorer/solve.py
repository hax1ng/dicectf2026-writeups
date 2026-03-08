#!/usr/bin/env python3
"""Explorer maze solver - uploads tiny binary to remote VM"""
from pwn import *
import base64
import time

context.log_level = 'info'

def wait_for_shell(r, timeout=60):
    """Wait for shell prompt by accumulating data until we see $ or #"""
    start = time.time()
    data = b''
    while time.time() - start < timeout:
        try:
            chunk = r.recv(4096, timeout=2)
            data += chunk
            text = data.decode(errors='replace')
            log.info(f"Boot output ({len(data)} bytes): ...{text[-80:]}")
            # Look for shell prompt indicators
            if b'$ ' in chunk or b'# ' in chunk or b'$\n' in chunk:
                log.info("Shell prompt detected!")
                return True
        except EOFError:
            log.warning("EOF during boot wait")
            return False
        except Exception:
            pass
    # Even if we didn't see prompt, try anyway after timeout
    log.warning(f"No prompt detected after {timeout}s, trying anyway...")
    return True

def extract_flag(text):
    """Extract dice{...} flag from text"""
    if 'dice{' in text:
        start = text.index('dice{')
        end = text.index('}', start) + 1
        return text[start:end]
    return None

def solve_remote():
    with open('solve_tiny', 'rb') as f:
        solver_bin = f.read()

    b64 = base64.b64encode(solver_bin).decode()
    log.info(f"Binary: {len(solver_bin)} bytes, b64: {len(b64)} bytes")

    r = remote('explorer.chals.dicec.tf', 1337)

    log.info("Waiting for boot...")
    wait_for_shell(r, timeout=60)
    time.sleep(1)

    # Send a simple command first to verify shell is responsive
    r.sendline(b'echo READY')
    time.sleep(1)
    try:
        data = r.recv(4096, timeout=5)
        log.info(f"Shell test: {data.decode(errors='replace').strip()}")
    except:
        log.warning("No response to echo, continuing anyway...")

    # Upload via base64 in chunks
    chunk_size = 768
    r.sendline(b'cat /dev/null > /tmp/s.b64')
    time.sleep(0.3)

    log.info(f"Uploading {len(b64)} bytes of base64...")
    for i in range(0, len(b64), chunk_size):
        chunk = b64[i:i+chunk_size]
        r.sendline(f"printf '%s' '{chunk}' >> /tmp/s.b64".encode())
        time.sleep(0.02)
        # Drain any output periodically to avoid buffer issues
        if (i // chunk_size) % 10 == 0:
            try:
                r.recv(4096, timeout=0.1)
            except:
                pass

    log.info("Upload complete, decoding...")
    time.sleep(1)
    r.sendline(b'base64 -d /tmp/s.b64 > /tmp/s && chmod +x /tmp/s')
    time.sleep(1)
    r.sendline(b'wc -c /tmp/s')
    time.sleep(1)
    try:
        data = r.recv(4096, timeout=3)
        log.info(f"File check: {data.decode(errors='replace').strip()}")
    except:
        pass

    log.info("Running solver...")
    r.sendline(b'/tmp/s')

    # Collect all output
    all_output = b''
    try:
        while True:
            line = r.recvline(timeout=120)
            all_output += line
            text = line.decode(errors='replace').strip()
            if text:
                print(text)
            flag = extract_flag(text)
            if flag:
                log.success(f"Flag: {flag}")
                with open('flag.txt', 'w') as f:
                    f.write(flag + '\n')
                break
    except EOFError:
        log.warning("Connection closed")
        try:
            remaining = r.recvall(timeout=5)
            all_output += remaining
        except:
            pass
        text = all_output.decode(errors='replace')
        print(text)
        flag = extract_flag(text)
        if flag:
            log.success(f"Flag: {flag}")
            with open('flag.txt', 'w') as f:
                f.write(flag + '\n')

    r.close()

if __name__ == '__main__':
    solve_remote()
