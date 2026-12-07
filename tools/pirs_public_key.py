#!/usr/bin/env python3
"""The genuine PIRS public verification modulus and an independent RSA oracle.

The SDK fork serves this public key to the retail font signature reader. Only
the public key is involved: no private keys, console keys or altered results.
"""
import struct
from verify_retail_firmware import KEY

PUBLIC_SIZE=0x110

def modulus():
    if len(KEY)!=PUBLIC_SIZE or struct.unpack_from(">IIQ",KEY)!=(32,3,0):
        raise ValueError("unexpected pinned PIRS public key header")
    # The existing PIRS checker consumes qword-little-endian, most significant
    # first. The SDK bignum routine consumes big-endian, least significant first.
    canonical=b"".join(KEY[i:i+8][::-1] for i in range(16,len(KEY),8))
    number=int.from_bytes(canonical,"big")
    if number.bit_length()!=2048 or not number&1:
        raise ValueError("invalid pinned public modulus")
    return number

def guest_number(number):
    if not 0<=number<1<<2048:raise ValueError("outside RSA-2048")
    return b"".join(((number>>(i*64))&((1<<64)-1)).to_bytes(8,"big") for i in range(32))

def guest_public_blob():
    return struct.pack(">IIQ",32,3,0)+guest_number(modulus())

PUBLIC_TEST_VECTORS=(
    (3,
     "e13ba01c923dfa01fe35b35d5ffcbf51c1b126368a83eeaa367bc0b359af052d470912d454a1a114f93e0d23be97b4521fb6289fa7f52c5044986ff28c4fd9001127e7b2fc546e56d6306ddd9e8e1463aab5120c04899e62b39978c4fb100cada2d503e35357dfb26eeaa5161c3cc02db0b3021e369bed66afc161796a6cca49c72a9e4fcea8117bc67d39c613f8cc4880e4dfd55cedf4f62cce9bea4c54803c8f2eefa1de959f0dca5229fce5616c71d56f909bc22888ee44dbe93fc31d9f66867a7183e1d7ad1121270371e1bb16a48eaa102679a95882ba9449be88109b680bd46fc966b9fad23477c02f76b441428c1bff7cbc3ccb934e10104b9ecd6511",
     "709d0d58fed8e454538d377412738071b2b38ebaadd8fe6b8143f5b5842ef71e0d14f504ae7becc1e2307f128bdb7cd4264bdb8ba3a2f8f443ffb4a7eec762a9acf555139840c8328bd8d6d41d6c546a6aa75f108630b812767dd1d3d7e45ffa714c6fbd414eedd9f7f1cde63691be48148ddf5af69cebc1eec45c1147be6f61e6ebcc5f65ea7037614aeb83c11e98fea37356de33fb176253118eeead96b50c0651f78dac386a4044abe7cac42e202fb5a055019f919d4f94ec8cd35fa2af2c934211b54e4e88cd1fce683c1bb021782a41fc7d86c9ebe97ea4a14ef2d05c9a518708c65f54bd361df3bc560de9bce22b6ed39d47c0c770813f965eee8e2f83"),
    (65537,
     "e56fad27678a07b55af45a125ddeb7e652d6e1ad7f16728e3b12b3111de6a9042a3a5a734ff885371e413f5f8a5a33740fc9888627faa338532443ae21a97ea7e327c4deacefa440c2d08765dd107fdcbbc76b61d72c6a72c8114c612c6d3703d1ca324d4065dfb798a8fe72287266b9253b10a8b5319c70d44b752c00a62e5dc1fa406330927e6fcc56eda9022e9e3b1ac931302ccf7c7a9c949cd96d1f8b27ad609be797d91fba89b2326928f56b67f1967a7c7bdca0ae5d40b176e9397df8c0756208967eb6bea20e86fff29d8f5c85575a82cbf6e882794dc6d0c7ff452721bc0c34e83a6f6050eb7c43abe90a15576ca9fe3292024afc5f37de94b01009",
     "78cfb6ae7df3c317c783fb73540711cb2206240c26f36c5cfcaf8a465e7cc48583be3fca51d043f2fb22873af152a05c567f02c4b3b757e6050a046ebf26e377bcd4fab78d3d107696a3678a2788a2bb0a648d5cbb359d761024c22e8607d0f0eef159fe2a0a4b6b11cb3ab34b06d6c6d97726baccae5d32e66d0ddde314e2cf5be18cf960853a30d6a2b63ec125cdb97055b4a8e4e51e8f8dda6b1fd2ccea19bfb99361ace039f3e976b6e322d949fe4e07d75e7c83d1868ec8f18fc65594935cf8af43ecefa05c3b587834e95e87b5fa69e2759c73c6156af783547ebe51f71c360c2679433420f0e6fc661d84048c14307427d81a1dc270c801dd59e5b756"),
)

TEST_HASH=bytes.fromhex("f71a4ac5cbaa6c4a4b06c3916559738be48c644d")

TEST_SALT=b"TEST_SIG01"

def reference_signature_result(signature,exponent,n):
    # Independent big-integer oracle: the original e-1 factors of R^-1.
    if not (0<=signature<n and exponent in (3,65537) and n.bit_length()==2048 and n&1):return None
    return pow(signature,exponent,n)*pow(1<<2048,1-exponent,n)%n
