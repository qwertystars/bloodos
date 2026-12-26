#!/usr/bin/env python3
"""Fixed synthetic ELF64 controls for serial RPC boundaries, exhaustion and failures."""
import struct
from pathlib import Path

ENTRY=0x402000; MAIN=0x402020
STATE=0x2008040
STATE_PORT=STATE+8
STATE_VALUE=STATE+16
STATE_PHASE=STATE+32
STATE_KIND=STATE+0
STATE_RPC_COUNT=STATE+64

def write_byte(addr,val):
    assert 0 <= addr < 0x100000000
    return bytes([0xC6,0x04,0x25])+struct.pack('<I',addr)+bytes([val&0xff])
def write_u64(addr,val):
    return bytes([0x48,0xB8])+struct.pack('<Q',val)+bytes([0x48,0xBF])+struct.pack('<Q',addr)+bytes([0x48,0x89,0x07])
def ret0(): return bytes([0xB0,0x00,0xC3])

def build_elf(code):
    assert len(code)<=0x80, len(code)
    ehdr=bytearray(64)
    ehdr[:16]=b'\x7fELF'+bytes([2,1,1,0])+bytes(8)
    struct.pack_into('<HHIQQQIHHHHHH',ehdr,16,2,62,1,ENTRY,64,0,0,64,56,2,0,0,0)
    ph=struct.pack('<IIQQQQQQ',1,4,0x200,0x400000,0x400000,0x100,0x100,4096)+struct.pack('<IIQQQQQQ',1,5,0x1000,ENTRY,ENTRY,0x100,0x100,4096)
    ro=bytes(i&0xff for i in range(0x100))
    text=bytearray([0xcc]*0x100)
    text[0:7]=bytes([0x31,0xed,0x48,0x83,0xe4,0xf0,0xe8])
    text[7:11]=struct.pack('<i',MAIN-(ENTRY+11))
    text[11:23]=bytes([0x0f,0x0b,0xf4,0xeb,0xfe]+[0xcc]*7)
    text[32:32+len(code)]=code
    blob=bytearray(0x1100); blob[:64]=ehdr; blob[64:64+len(ph)]=ph; blob[0x200:0x300]=ro; blob[0x1000:0x1100]=text
    return bytes(blob)

def publish_req(port, kind, value=0):
    out=bytearray()
    out += write_u64(STATE_PORT, port)
    if kind == 2:
        out += write_u64(STATE_VALUE, value)
    out += write_u64(STATE_KIND, kind)
    return bytes(out)

def invalid_case(port, kind, value=0):
    return publish_req(port, kind, value) + ret0()

def one_shot_case(port, kind, value=0):
    # First call (rpc_count==0) publishes one request; after emitter clears kind/increments count,
    # second call returns guest value 0x30 (QEMU exit 97). On first call return0 with request kind.
    code = bytearray(bytes([0x8A,0x04,0x25])+struct.pack('<I',STATE_RPC_COUNT))
    code += bytes([0x84,0xC0])             # test al,al
    jnz = len(code); code += bytes([0x75,0]) # jnz second
    code += publish_req(port,kind,value)
    code += ret0()
    second = len(code)
    code += bytes([0xB0,0x30,0xC3])        # mov al,0x30; ret
    code[jnz+1] = second-(jnz+2)
    return bytes(code)

def limit_case(max_requests):
    # First call seeds rpc_count=MAX-1 and publishes valid OUT 0x3ff; second call re-publishes the
    # request without resetting count so the emitter increments to MAX+1 -> RPC-limit fatal.
    code = bytearray(bytes([0x8A,0x04,0x25])+struct.pack('<I',STATE_PHASE))
    code += bytes([0x84,0xC0])
    jnz = len(code); code += bytes([0x75,0])
    code += write_u64(STATE_RPC_COUNT, max_requests-1)
    code += write_byte(STATE_PHASE,1)
    code += write_byte(STATE_PORT,0xff)
    code += write_byte(STATE_PORT+1,0x03)
    code += write_byte(STATE_KIND,2)
    code += ret0()
    second = len(code)
    code += write_byte(STATE_KIND,2)
    code += ret0()
    code[jnz+1] = second-(jnz+2)
    return bytes(code)

def make():
    out=Path(__file__).resolve().parent/'out'; out.mkdir(parents=True, exist_ok=True)
    max_requests=25800267
    cases={
      # invalid port authority: lower/upper/16-bit max/64-bit huge for both IN and OUT
      'neg-in-low': invalid_case(0x3f7,1),
      'neg-in-high': invalid_case(0x400,1),
      'neg-in-max': invalid_case(0xffff,1),
      'neg-in-huge': invalid_case(0xffffffffffffffff,1),
      'neg-out-low': invalid_case(0x3f7,2,0),
      'neg-out-high': invalid_case(0x400,2,0),
      'neg-out-max': invalid_case(0xffff,2,0),
      'neg-out-huge': invalid_case(0xffffffffffffffff,2,0),
      # valid COM1 boundaries for IN/OUT: second call returns 0x30 -> QEMU exit 97
      'accept-in-low': one_shot_case(0x3f8,1),
      'accept-in-high': one_shot_case(0x3ff,1),
      'accept-out-low': one_shot_case(0x3f8,2,0),
      'accept-out-high': one_shot_case(0x3ff,2,0),
      # malformed/false return with no request; unknown kind; RPC cap exhaustion
      'neg-false-return': ret0(),
      'neg-unknown': invalid_case(0,99),  # kind 99 written last, port irrelevant
      'neg-limit': limit_case(max_requests),
    }
    for name,code in cases.items():
        blob=build_elf(code)
        assert b'\x0f\x05' not in blob[0x1000:0x1100]
        (out/f'{name}.elf').write_bytes(blob)
    print('synthetic_controls_ok', len(cases))

if __name__=='__main__':
    make()
