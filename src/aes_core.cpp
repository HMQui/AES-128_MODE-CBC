#include "aes_core.h"
#include <stdexcept> // For std::runtime_error
#include <cstring>

// --- Define Constants ---

// Standard FIPS-197 S-Box table
const byte sbox[256] = {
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

// Inverse S-Box table
const byte inv_sbox[256] = {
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

// Round Constants - Rcon
const word Rcon[10] = {
    0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
    0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000};

// --- Implement Functions ---

word SubWord(word w)
{
    // Extract 32-bit word into 4 bytes
    byte b0 = (w >> 24) & 0xFF;
    byte b1 = (w >> 16) & 0xFF;
    byte b2 = (w >> 8) & 0xFF;
    byte b3 = (w) & 0xFF;

    // Apply S-Box to each byte
    b0 = sbox[b0];
    b1 = sbox[b1];
    b2 = sbox[b2];
    b3 = sbox[b3];

    // Combine 4 bytes back into 1 word
    return (static_cast<word>(b0) << 24) |
           (static_cast<word>(b1) << 16) |
           (static_cast<word>(b2) << 8) |
           (static_cast<word>(b3));
}

word RotWord(word w)
{
    // [b0, b1, b2, b3] -> [b1, b2, b3, b0]
    // Equivalent to rotating left 8 bits
    return (w << 8) | (w >> 24);
}

// Helper function to convert 4 bytes to 1 word (Big-endian)
inline word BytesToWord(byte b0, byte b1, byte b2, byte b3)
{
    return (static_cast<word>(b0) << 24) |
           (static_cast<word>(b1) << 16) |
           (static_cast<word>(b2) << 8) |
           (static_cast<word>(b3));
}

void KeyExpansion(const std::vector<byte> &masterKey, std::vector<byte> &expandedKey)
{
    if (masterKey.size() != 16)
    {
        throw std::runtime_error("KeyExpansion Error: Master Key must be 16 bytes.");
    }
    expandedKey.resize(176);
    word tempWords[44];

    // Step 1: copy the original key into tempWords
    for (int i = 0; i < 4; ++i)
    {
        tempWords[i] = BytesToWord(masterKey[4 * i], masterKey[4 * i + 1], masterKey[4 * i + 2], masterKey[4 * i + 3]);
    }

    // Step 2: generate the remaining 40 words for the key schedule
    for (int i = 4; i < 44; ++i)
    {
        word temp = tempWords[i - 1];
        if (i % 4 == 0)
        {
            temp = SubWord(RotWord(temp)) ^ Rcon[i / 4 - 1];
        }
        tempWords[i] = tempWords[i - 4] ^ temp;
    }

    // Step 3: convert 44 words to 176 bytes (expandedKey)
    for (int i = 0; i < 44; ++i)
    {
        expandedKey[4 * i + 0] = (tempWords[i] >> 24) & 0xFF;
        expandedKey[4 * i + 1] = (tempWords[i] >> 16) & 0xFF;
        expandedKey[4 * i + 2] = (tempWords[i] >> 8) & 0xFF;
        expandedKey[4 * i + 3] = (tempWords[i]) & 0xFF;
    }
}

// --- Helper functions for MixColumns (Galois Field multiplication) ---

// Multiply by x (0x02) in GF(2^8), also called xtime()
inline byte gmul_02(byte a)
{
    return (a & 0x80) ? ((a << 1) ^ 0x1b) : (a << 1);
}
// Multiply by 0x03 (gmul_02(a) XOR a)
inline byte gmul_03(byte a) { return gmul_02(a) ^ a; }
// Multiply by 0x09
inline byte gmul_09(byte a) { return gmul_02(gmul_02(gmul_02(a))) ^ a; }
// Multiply by 0x0b
inline byte gmul_0b(byte a) { return gmul_02(gmul_02(gmul_02(a))) ^ gmul_02(a) ^ a; }
// Multiply by 0x0d
inline byte gmul_0d(byte a) { return gmul_02(gmul_02(gmul_02(a))) ^ gmul_02(gmul_02(a)) ^ a; }
// Multiply by 0x0e
inline byte gmul_0e(byte a) { return gmul_02(gmul_02(gmul_02(a))) ^ gmul_02(gmul_02(a)) ^ gmul_02(a); }

// --- Implement Round Functions ---

// Copy 16-byte flat array to 4x4 state (column-major)
inline void CopyToState(const byte in[16], State &state)
{
    for (int c = 0; c < 4; ++c)
    {
        for (int r = 0; r < 4; ++r)
        {
            state[c][r] = in[c * 4 + r];
        }
    }
}

// Copy 4x4 state back to 16-byte flat array
inline void CopyFromState(const State &state, byte out[16])
{
    for (int c = 0; c < 4; ++c)
    {
        for (int r = 0; r < 4; ++r)
        {
            out[c * 4 + r] = state[c][r];
        }
    }
}

void SubBytes(State &state)
{
    for (int r = 0; r < 4; ++r)
    {
        for (int c = 0; c < 4; ++c)
        {
            state[c][r] = sbox[state[c][r]];
        }
    }
}

void InvSubBytes(State &state)
{
    for (int r = 0; r < 4; ++r)
    {
        for (int c = 0; c < 4; ++c)
        {
            state[c][r] = inv_sbox[state[c][r]];
        }
    }
}

void ShiftRows(State &state)
{
    byte temp;
    // Row 0: no change
    // Row 1: rotate left 1
    temp = state[0][1];
    state[0][1] = state[1][1];
    state[1][1] = state[2][1];
    state[2][1] = state[3][1];
    state[3][1] = temp;
    // Row 2: rotate left 2
    temp = state[0][2];
    state[0][2] = state[2][2];
    state[2][2] = temp;
    temp = state[1][2];
    state[1][2] = state[3][2];
    state[3][2] = temp;
    // Row 3: rotate left 3 (or rotate right 1)
    temp = state[3][3];
    state[3][3] = state[2][3];
    state[2][3] = state[1][3];
    state[1][3] = state[0][3];
    state[0][3] = temp;
}

void InvShiftRows(State &state)
{
    byte temp;
    // Row 0: no change
    // Row 1: rotate right 1
    temp = state[3][1];
    state[3][1] = state[2][1];
    state[2][1] = state[1][1];
    state[1][1] = state[0][1];
    state[0][1] = temp;
    // Row 2: rotate right 2
    temp = state[0][2];
    state[0][2] = state[2][2];
    state[2][2] = temp;
    temp = state[1][2];
    state[1][2] = state[3][2];
    state[3][2] = temp;
    // Row 3: rotate right 3 (or rotate left 1)
    temp = state[0][3];
    state[0][3] = state[1][3];
    state[1][3] = state[2][3];
    state[2][3] = state[3][3];
    state[3][3] = temp;
}

void MixColumns(State &state)
{
    byte a[4];
    for (int c = 0; c < 4; ++c)
    {
        // Copy column
        for (int r = 0; r < 4; ++r)
        {
            a[r] = state[c][r];
        }
        // Matrix multiplication
        state[c][0] = gmul_02(a[0]) ^ gmul_03(a[1]) ^ a[2] ^ a[3];
        state[c][1] = a[0] ^ gmul_02(a[1]) ^ gmul_03(a[2]) ^ a[3];
        state[c][2] = a[0] ^ a[1] ^ gmul_02(a[2]) ^ gmul_03(a[3]);
        state[c][3] = gmul_03(a[0]) ^ a[1] ^ a[2] ^ gmul_02(a[3]);
    }
}

void InvMixColumns(State &state)
{
    byte a[4];
    for (int c = 0; c < 4; ++c)
    {
        // Copy column
        for (int r = 0; r < 4; ++r)
        {
            a[r] = state[c][r];
        }
        // Inverse matrix multiplication
        state[c][0] = gmul_0e(a[0]) ^ gmul_0b(a[1]) ^ gmul_0d(a[2]) ^ gmul_09(a[3]);
        state[c][1] = gmul_09(a[0]) ^ gmul_0e(a[1]) ^ gmul_0b(a[2]) ^ gmul_0d(a[3]);
        state[c][2] = gmul_0d(a[0]) ^ gmul_09(a[1]) ^ gmul_0e(a[2]) ^ gmul_0b(a[3]);
        state[c][3] = gmul_0b(a[0]) ^ gmul_0d(a[1]) ^ gmul_09(a[2]) ^ gmul_0e(a[3]);
    }
}

void AddRoundKey(State &state, const byte *roundKey)
{
    // roundKey is 16 bytes (1 round key)
    for (int c = 0; c < 4; ++c)
    {
        for (int r = 0; r < 4; ++r)
        {
            // XOR each byte
            state[c][r] ^= roundKey[c * 4 + r];
        }
    }
}

// --- Main Encryption/Decryption Functions ---

void AES128_Encrypt(const byte in[16], byte out[16], const std::vector<byte> &expandedKey)
{
    State state;
    CopyToState(in, state); // Copy input to state

    // Round 0: AddRoundKey only
    AddRoundKey(state, &expandedKey[0]);

    // 9 main rounds
    for (int round = 1; round < 10; ++round)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, &expandedKey[round * 16]); // Get 16-byte round key
    }

    // Round 10 (Last round): No MixColumns
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, &expandedKey[10 * 16]);

    CopyFromState(state, out); // Copy state to output
}

void AES128_Decrypt(const byte in[16], byte out[16], const std::vector<byte> &expandedKey)
{
    State state;
    CopyToState(in, state);

    // Start from round 10 (reverse order of encryption final round)
    AddRoundKey(state, &expandedKey[10 * 16]);

    // 9 main rounds (in reverse)
    for (int round = 9; round >= 1; --round)
    {
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, &expandedKey[round * 16]);
        InvMixColumns(state); // InvMixColumns là BƯỚC CUỐI
    }

    // Final round (round 0 in reverse)
    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(state, &expandedKey[0]);

    CopyFromState(state, out);
}

// --- XOR Helper Function ---
void xor_blocks(byte out[16], const byte a[16], const byte b[16])
{
    for (int i = 0; i < 16; ++i)
    {
        out[i] = a[i] ^ b[i];
    }
}

// --- Implement Padding (PKCS#7) ---

void AddPadding(std::vector<byte> &data)
{
    size_t dataLen = data.size();
    // Calculate number of padding bytes needed
    // Block size is always 16
    byte padValue = 16 - (dataLen % 16);

    // Append `padValue` bytes, each with value `padValue`
    for (int i = 0; i < padValue; ++i)
    {
        data.push_back(padValue);
    }
}

bool RemovePadding(std::vector<byte> &data)
{
    if (data.empty())
    {
        return false; // Cannot remove padding from empty data
    }

    // Get value of last padding byte
    byte padValue = data.back();

    // Check if padding value is valid (1 -> 16)
    if (padValue == 0 || padValue > 16)
    {
        return false;
    }

    // Check if there are enough bytes to remove
    if (data.size() < padValue)
    {
        return false;
    }

    // Check if all padding bytes have correct value
    for (size_t i = data.size() - padValue; i < data.size(); ++i)
    {
        if (data[i] != padValue)
        {
            return false; // Padding error
        }
    }

    // Remove padding
    data.resize(data.size() - padValue);
    return true;
}

// --- Implement CBC Mode ---

std::vector<byte> AES128_CBC_Encrypt(
    const std::vector<byte> &plaintext,
    const std::vector<byte> &key,
    const std::vector<byte> &iv)
{

    if (key.size() != 16 || iv.size() != 16)
    {
        throw std::runtime_error("CBC Encrypt Error: Key and IV must be 16 bytes.");
    }

    // 1. Get key schedule
    std::vector<byte> expandedKey;
    KeyExpansion(key, expandedKey);

    // 2. Copy plaintext and add padding
    std::vector<byte> paddedText = plaintext;
    AddPadding(paddedText);

    std::vector<byte> ciphertext;
    ciphertext.resize(paddedText.size());

    byte previousBlock[16];
    memcpy(previousBlock, iv.data(), 16); // Previous block = IV

    byte block[16];
    byte encryptedBlock[16];

    // 3. CBC loop
    for (size_t i = 0; i < paddedText.size(); i += 16)
    {
        // block = plaintext_chunk XOR previousBlock
        xor_blocks(block, &paddedText[i], previousBlock);

        // encryptedBlock = AES_Encrypt(block)
        AES128_Encrypt(block, encryptedBlock, expandedKey);

        // Write to output
        memcpy(&ciphertext[i], encryptedBlock, 16);

        // previousBlock = encryptedBlock (for next iteration)
        memcpy(previousBlock, encryptedBlock, 16);
    }

    return ciphertext;
}

std::vector<byte> AES128_CBC_Decrypt(
    const std::vector<byte> &ciphertext,
    const std::vector<byte> &key,
    const std::vector<byte> &iv)
{

    if (key.size() != 16 || iv.size() != 16)
    {
        throw std::runtime_error("CBC Decrypt Error: Key and IV must be 16 bytes.");
    }
    if (ciphertext.size() % 16 != 0 || ciphertext.empty())
    {
        throw std::runtime_error("CBC Decrypt Error: Ciphertext must be multiple of 16 and not empty.");
    }

    // 1. Get key schedule
    std::vector<byte> expandedKey;
    KeyExpansion(key, expandedKey);

    std::vector<byte> decryptedPaddedText;
    decryptedPaddedText.resize(ciphertext.size());

    byte previousBlock[16];
    memcpy(previousBlock, iv.data(), 16); // Previous block = IV

    byte block[16];
    byte decryptedBlock[16];

    // 2. CBC loop
    for (size_t i = 0; i < ciphertext.size(); i += 16)
    {
        // decryptedBlock = AES_Decrypt(ciphertext_chunk)
        AES128_Decrypt(&ciphertext[i], decryptedBlock, expandedKey);

        // block = decryptedBlock XOR previousBlock
        xor_blocks(block, decryptedBlock, previousBlock);

        // Write to output
        memcpy(&decryptedPaddedText[i], block, 16);

        // previousBlock = ciphertext_chunk (for next iteration)
        memcpy(previousBlock, &ciphertext[i], 16);
    }

    // 3. Remove padding
    if (!RemovePadding(decryptedPaddedText))
    {
        throw std::runtime_error("CBC Decrypt Error: Invalid padding!");
    }

    return decryptedPaddedText;
}

std::vector<byte> AES128_CBC_Encrypt_NoPadding(
    const std::vector<byte> &plaintext,
    const std::vector<byte> &key,
    const std::vector<byte> &iv)
{
    if (key.size() != 16 || iv.size() != 16)
    {
        throw std::runtime_error("CBC Encrypt Error: Key and IV must be 16 bytes.");
    }

    if (plaintext.size() % 16 != 0)
    {
        throw std::runtime_error("CBC Encrypt (No Padding) Error: Plaintext must be multiple of 16.");
    }

    std::vector<byte> expandedKey;
    KeyExpansion(key, expandedKey);

    std::vector<byte> ciphertext;
    ciphertext.resize(plaintext.size());

    byte previousBlock[16];
    memcpy(previousBlock, iv.data(), 16);

    byte block[16];
    byte encryptedBlock[16];

    for (size_t i = 0; i < plaintext.size(); i += 16)
    {
        xor_blocks(block, &plaintext[i], previousBlock);
        AES128_Encrypt(block, encryptedBlock, expandedKey);
        memcpy(&ciphertext[i], encryptedBlock, 16);
        memcpy(previousBlock, encryptedBlock, 16);
    }

    return ciphertext;
}

std::vector<byte> AES128_CBC_Decrypt_NoPadding(
    const std::vector<byte> &ciphertext,
    const std::vector<byte> &key,
    const std::vector<byte> &iv)
{
    if (key.size() != 16 || iv.size() != 16)
    {
        throw std::runtime_error("CBC Decrypt Error: Key and IV must be 16 bytes.");
    }
    if (ciphertext.size() % 16 != 0 || ciphertext.empty())
    {
        throw std::runtime_error("CBC Decrypt Error: Ciphertext must be multiple of 16 and not empty.");
    }

    // 1. Get key schedule
    std::vector<byte> expandedKey;
    KeyExpansion(key, expandedKey);

    std::vector<byte> decryptedText;
    decryptedText.resize(ciphertext.size());

    byte previousBlock[16];
    memcpy(previousBlock, iv.data(), 16); // Previous block = IV

    byte block[16];
    byte decryptedBlock[16];

    // 2. CBC loop
    for (size_t i = 0; i < ciphertext.size(); i += 16)
    {
        // decryptedBlock = AES_Decrypt(ciphertext_chunk)
        AES128_Decrypt(&ciphertext[i], decryptedBlock, expandedKey);

        // block = decryptedBlock XOR previousBlock
        xor_blocks(block, decryptedBlock, previousBlock);

        // Write to output
        memcpy(&decryptedText[i], block, 16);

        // previousBlock = ciphertext_chunk (for next iteration)
        memcpy(previousBlock, &ciphertext[i], 16);
    }

    return decryptedText;
}