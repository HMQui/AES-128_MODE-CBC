#ifndef AES_TOOL_H
#define AES_TOOL_H

#include <vector>
#include <cstdint>
#include <stdexcept>

// Clear type aliases
using byte = uint8_t;
using word = uint32_t;

// AES constants
#define AES_BLOCKLEN 16    // block size in bytes
#define AES_KEYLEN 16      // AES-128 key size in bytes
#define AES_keyExpSize 176 // expanded key size (11 round keys * 16 bytes)

// State is a 4x4 column-major byte array
using State = byte[4][4];

class AESTool
{
public:
    // Public API
    // Construct with 16-byte key and 16-byte IV
    AESTool(const std::vector<byte> &key, const std::vector<byte> &iv);

    // CBC with PKCS#7 padding
    std::vector<byte> encrypt_cbc(const std::vector<byte> &plaintext);
    std::vector<byte> decrypt_cbc(const std::vector<byte> &ciphertext);

    // CBC without padding (used for Known Answer Tests)
    std::vector<byte> encrypt_cbc_nopadding(const std::vector<byte> &plaintext);
    std::vector<byte> decrypt_cbc_nopadding(const std::vector<byte> &ciphertext);

private:
    // Internal state
    byte m_roundKey[AES_keyExpSize];
    byte m_iv[AES_BLOCKLEN];

    // AES core (ported from C implementation)
    void KeyExpansion(const byte *key);
    void Cipher(State *state);
    void InvCipher(State *state);

    // Round helpers
    void AddRoundKey(uint8_t round, State *state);
    void SubBytes(State *state);
    void ShiftRows(State *state);
    void MixColumns(State *state);
    void InvSubBytes(State *state);
    void InvShiftRows(State *state);
    void InvMixColumns(State *state);

    // Padding helpers
    void AddPadding(std::vector<byte> &data) const;
    bool RemovePadding(std::vector<byte> &data) const;
};

#endif // AES_TOOL_H