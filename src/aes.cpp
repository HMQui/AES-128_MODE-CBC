#include "aes.h"
#include <stdexcept>
#include <cstring>

// --- Constants (ported from aes.c) ---
static const byte sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

//
static const byte rsbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d};

//
static const uint8_t Rcon[11] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
#
// --- Helpers (ported from aes.c) ---
#define getSBoxValue(num) (sbox[(num)])
#define getSBoxInvert(num) (rsbox[(num)])

//
static byte xtime(byte x)
{
    return ((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

//
#define Multiply(x, y) (                        \
    (((y & 1) * x)) ^                           \
    (((y >> 1) & 1) * xtime(x)) ^               \
    (((y >> 2) & 1) * xtime(xtime(x))) ^        \
    (((y >> 3) & 1) * xtime(xtime(xtime(x)))) ^ \
    (((y >> 4) & 1) * xtime(xtime(xtime(xtime(x))))))

// --- AESTool class implementation ---

// 1. Constructor

AESTool::AESTool(const std::vector<byte> &key, const std::vector<byte> &iv)
{
    if (key.size() != AES_KEYLEN)
    {
        throw std::runtime_error("Key must be 16 bytes (AES-128).");
    }
    if (iv.size() != AES_BLOCKLEN)
    {
        throw std::runtime_error("IV must be 16 bytes.");
    }

    // Expand the key and copy IV
    KeyExpansion(key.data());
    memcpy(m_iv, iv.data(), AES_BLOCKLEN);
}

// 2. Key expansion (direct port from aes.c)

void AESTool::KeyExpansion(const byte *Key)
{
    unsigned i, j, k;
    byte tempa[4]; // temporary 4-byte buffer used during key expansion

    // AES constants
    const int Nk = 4; // AES-128
    const int Nb = 4;
    const int Nr = 10;

    // first round key is the original key
    for (i = 0; i < Nk; ++i)
    {
        m_roundKey[(i * 4) + 0] = Key[(i * 4) + 0];
        m_roundKey[(i * 4) + 1] = Key[(i * 4) + 1];
        m_roundKey[(i * 4) + 2] = Key[(i * 4) + 2];
        m_roundKey[(i * 4) + 3] = Key[(i * 4) + 3];
    }

    // generate remaining round keys
    for (i = Nk; i < Nb * (Nr + 1); ++i)
    {
        k = (i - 1) * 4;
        tempa[0] = m_roundKey[k + 0];
        tempa[1] = m_roundKey[k + 1];
        tempa[2] = m_roundKey[k + 2];
        tempa[3] = m_roundKey[k + 3];

        if (i % Nk == 0)
        {
            // RotWord
            {
                const byte u8tmp = tempa[0];
                tempa[0] = tempa[1];
                tempa[1] = tempa[2];
                tempa[2] = tempa[3];
                tempa[3] = u8tmp;
            }
            // SubWord
            {
                tempa[0] = getSBoxValue(tempa[0]);
                tempa[1] = getSBoxValue(tempa[1]);
                tempa[2] = getSBoxValue(tempa[2]);
                tempa[3] = getSBoxValue(tempa[3]);
            }
            tempa[0] = tempa[0] ^ Rcon[i / Nk];
        }

        // final XOR to produce round key
        j = i * 4;
        k = (i - Nk) * 4;
        m_roundKey[j + 0] = m_roundKey[k + 0] ^ tempa[0];
        m_roundKey[j + 1] = m_roundKey[k + 1] ^ tempa[1];
        m_roundKey[j + 2] = m_roundKey[k + 2] ^ tempa[2];
        m_roundKey[j + 3] = m_roundKey[k + 3] ^ tempa[3];
    }
}

// 3. Round helper functions (ported from aes.c)

void AESTool::AddRoundKey(uint8_t round, State *state)
{
    const int Nb = 4;
    for (uint8_t i = 0; i < 4; ++i)
    {
        for (uint8_t j = 0; j < 4; ++j)
        {
            (*state)[i][j] ^= m_roundKey[(round * Nb * 4) + (i * Nb) + j];
        }
    }
}

// SubBytes
void AESTool::SubBytes(State *state)
{
    for (uint8_t i = 0; i < 4; ++i)
    {
        for (uint8_t j = 0; j < 4; ++j)
        {
            (*state)[j][i] = getSBoxValue((*state)[j][i]);
        }
    }
}

// InvSubBytes
void AESTool::InvSubBytes(State *state)
{
    for (uint8_t i = 0; i < 4; ++i)
    {
        for (uint8_t j = 0; j < 4; ++j)
        {
            (*state)[j][i] = getSBoxInvert((*state)[j][i]);
        }
    }
}

// ShiftRows
void AESTool::ShiftRows(State *state)
{
    byte temp;
    // row 1
    temp = (*state)[0][1];
    (*state)[0][1] = (*state)[1][1];
    (*state)[1][1] = (*state)[2][1];
    (*state)[2][1] = (*state)[3][1];
    (*state)[3][1] = temp;
    // row 2
    temp = (*state)[0][2];
    (*state)[0][2] = (*state)[2][2];
    (*state)[2][2] = temp;
    temp = (*state)[1][2];
    (*state)[1][2] = (*state)[3][2];
    (*state)[3][2] = temp;
    // row 3
    temp = (*state)[0][3];
    (*state)[0][3] = (*state)[3][3];
    (*state)[3][3] = (*state)[2][3];
    (*state)[2][3] = (*state)[1][3];
    (*state)[1][3] = temp;
}

// InvShiftRows
void AESTool::InvShiftRows(State *state)
{
    byte temp;
    // row 1
    temp = (*state)[3][1];
    (*state)[3][1] = (*state)[2][1];
    (*state)[2][1] = (*state)[1][1];
    (*state)[1][1] = (*state)[0][1];
    (*state)[0][1] = temp;
    // row 2
    temp = (*state)[0][2];
    (*state)[0][2] = (*state)[2][2];
    (*state)[2][2] = temp;
    temp = (*state)[1][2];
    (*state)[1][2] = (*state)[3][2];
    (*state)[3][2] = temp;
    // row 3
    temp = (*state)[0][3];
    (*state)[0][3] = (*state)[1][3];
    (*state)[1][3] = (*state)[2][3];
    (*state)[2][3] = (*state)[3][3];
    (*state)[3][3] = temp;
}

// MixColumns
void AESTool::MixColumns(State *state)
{
    uint8_t i, Tmp, Tm, t;
    for (i = 0; i < 4; ++i)
    {
        t = (*state)[i][0];
        Tmp = (*state)[i][0] ^ (*state)[i][1] ^ (*state)[i][2] ^ (*state)[i][3];
        Tm = (*state)[i][0] ^ (*state)[i][1];
        Tm = xtime(Tm);
        (*state)[i][0] ^= Tm ^ Tmp;
        Tm = (*state)[i][1] ^ (*state)[i][2];
        Tm = xtime(Tm);
        (*state)[i][1] ^= Tm ^ Tmp;
        Tm = (*state)[i][2] ^ (*state)[i][3];
        Tm = xtime(Tm);
        (*state)[i][2] ^= Tm ^ Tmp;
        Tm = (*state)[i][3] ^ t;
        Tm = xtime(Tm);
        (*state)[i][3] ^= Tm ^ Tmp;
    }
}

// InvMixColumns
void AESTool::InvMixColumns(State *state)
{
    int i;
    uint8_t a, b, c, d;
    for (i = 0; i < 4; ++i)
    {
        a = (*state)[i][0];
        b = (*state)[i][1];
        c = (*state)[i][2];
        d = (*state)[i][3];

        (*state)[i][0] = Multiply(a, 0x0e) ^ Multiply(b, 0x0b) ^ Multiply(c, 0x0d) ^ Multiply(d, 0x09);
        (*state)[i][1] = Multiply(a, 0x09) ^ Multiply(b, 0x0e) ^ Multiply(c, 0x0b) ^ Multiply(d, 0x0d);
        (*state)[i][2] = Multiply(a, 0x0d) ^ Multiply(b, 0x09) ^ Multiply(c, 0x0e) ^ Multiply(d, 0x0b);
        (*state)[i][3] = Multiply(a, 0x0b) ^ Multiply(b, 0x0d) ^ Multiply(c, 0x09) ^ Multiply(d, 0x0e);
    }
}

// 4. Cipher (encryption core)
void AESTool::Cipher(State *state)
{
    const int Nr = 10; // AES-128 rounds
    uint8_t round = 0;

    AddRoundKey(0, state);
    for (round = 1; round < Nr; ++round)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(round, state);
    }
    // Final round (no MixColumns)
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(Nr, state);
}

// 5. InvCipher (decryption core)
void AESTool::InvCipher(State *state)
{
    const int Nr = 10;
    uint8_t round = 0;

    AddRoundKey(Nr, state);
    for (round = (Nr - 1); round > 0; --round)
    {
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(round, state);
        InvMixColumns(state);
    }
    // Final round
    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(0, state);
}

// 6. Padding helpers
void AESTool::AddPadding(std::vector<byte> &data) const
{
    size_t dataLen = data.size();
    byte padValue = AES_BLOCKLEN - (dataLen % AES_BLOCKLEN);
    for (int i = 0; i < padValue; ++i)
    {
        data.push_back(padValue);
    }
}

bool AESTool::RemovePadding(std::vector<byte> &data) const
{
    if (data.empty())
        return false;
    byte padValue = data.back();
    if (padValue == 0 || padValue > AES_BLOCKLEN)
        return false;
    if (data.size() < padValue)
        return false;
    for (size_t i = data.size() - padValue; i < data.size(); ++i)
    {
        if (data[i] != padValue)
            return false;
    }
    data.resize(data.size() - padValue);
    return true;
}

// 7. Public interface: CBC with padding
std::vector<byte> AESTool::encrypt_cbc(const std::vector<byte> &plaintext)
{
    // copy and pad
    std::vector<byte> data = plaintext;
    AddPadding(data);

    // prepare IV copy
    byte iv[AES_BLOCKLEN];
    memcpy(iv, m_iv, AES_BLOCKLEN);

    std::vector<byte> ciphertext(data.size());

    // CBC loop
    for (size_t i = 0; i < data.size(); i += AES_BLOCKLEN)
    {
        byte *block = &data[i];
        // XOR with IV
        for (uint8_t j = 0; j < AES_BLOCKLEN; ++j)
        {
            block[j] ^= iv[j];
        }

        // Mã hóa (port từ Cipher)
        Cipher(reinterpret_cast<State *>(block));

        // Lưu IV tiếp theo (port từ Iv = buf)
        memcpy(iv, block, AES_BLOCKLEN);
        // Sao chép kết quả vào ciphertext
        memcpy(&ciphertext[i], block, AES_BLOCKLEN);
    }
    return ciphertext;
}

std::vector<byte> AESTool::decrypt_cbc(const std::vector<byte> &ciphertext)
{
    if (ciphertext.size() % AES_BLOCKLEN != 0)
    {
        throw std::runtime_error("Ciphertext size must be a multiple of 16.");
    }

    // 1. Chuẩn bị IV (port từ AES_CBC_decrypt_buffer)
    byte iv[AES_BLOCKLEN];
    memcpy(iv, m_iv, AES_BLOCKLEN);

    std::vector<byte> plaintext(ciphertext.size());
    byte storeNextIv[AES_BLOCKLEN];

    // 2. Vòng lặp CBC
    for (size_t i = 0; i < ciphertext.size(); i += AES_BLOCKLEN)
    {
        byte *block = &plaintext[i];

        // Sao chép khối ciphertext vào buffer (vì InvCipher sửa đổi tại chỗ)
        memcpy(block, &ciphertext[i], AES_BLOCKLEN);

        // Lưu IV tiếp theo (port từ storeNextIv)
        memcpy(storeNextIv, block, AES_BLOCKLEN);

        // Giải mã (port từ InvCipher)
        InvCipher(reinterpret_cast<State *>(block));

        // XOR (port từ XorWithIv)
        for (uint8_t j = 0; j < AES_BLOCKLEN; ++j)
        {
            block[j] ^= iv[j];
        }

        // Cập nhật IV (port từ memcpy(ctx->Iv, storeNextIv...))
        memcpy(iv, storeNextIv, AES_BLOCKLEN);
    }

    // 3. Xóa padding
    if (!RemovePadding(plaintext))
    {
        throw std::runtime_error("Invalid padding detected!");
    }

    return plaintext;
}

std::vector<byte> AESTool::encrypt_cbc_nopadding(const std::vector<byte> &plaintext)
{
    if (plaintext.size() % AES_BLOCKLEN != 0)
        throw std::runtime_error("No-padding encrypt: plaintext size must be a multiple of 16.");

    byte iv[AES_BLOCKLEN];
    memcpy(iv, m_iv, AES_BLOCKLEN);

    // operate in-place on a copy
    std::vector<byte> ciphertext = plaintext;
    for (size_t i = 0; i < ciphertext.size(); i += AES_BLOCKLEN)
    {
        byte *block = &ciphertext[i];
        for (uint8_t j = 0; j < AES_BLOCKLEN; ++j)
            block[j] ^= iv[j];
        Cipher(reinterpret_cast<State *>(block));
        memcpy(iv, block, AES_BLOCKLEN);
    }
    return ciphertext;
}

std::vector<byte> AESTool::decrypt_cbc_nopadding(const std::vector<byte> &ciphertext)
{
    if (ciphertext.size() % AES_BLOCKLEN != 0)
        throw std::runtime_error("No-padding decrypt: ciphertext size must be a multiple of 16.");

    byte iv[AES_BLOCKLEN];
    memcpy(iv, m_iv, AES_BLOCKLEN);

    std::vector<byte> plaintext(ciphertext.size());
    byte storeNextIv[AES_BLOCKLEN];
    for (size_t i = 0; i < ciphertext.size(); i += AES_BLOCKLEN)
    {
        byte *block = &plaintext[i];
        memcpy(block, &ciphertext[i], AES_BLOCKLEN);
        memcpy(storeNextIv, block, AES_BLOCKLEN);
        InvCipher(reinterpret_cast<State *>(block));
        for (uint8_t j = 0; j < AES_BLOCKLEN; ++j)
            block[j] ^= iv[j];
        memcpy(iv, storeNextIv, AES_BLOCKLEN);
    }
    // do not remove padding
    return plaintext;
}