#ifndef AES_CORE_H
#define AES_CORE_H

#include <vector>
#include <cstdint>

using byte = uint8_t;
using word = uint32_t;

extern const byte sbox[256];
extern const byte inv_sbox[256];
extern const word Rcon[10];

word SubWord(word w);
word RotWord(word w);
void KeyExpansion(const std::vector<byte> &masterKey, std::vector<byte> &expandedKey);

using State = byte[4][4];

void SubBytes(State &state);
void InvSubBytes(State &state);
void ShiftRows(State &state);
void InvShiftRows(State &state);
void MixColumns(State &state);
void InvMixColumns(State &state);
void AddRoundKey(State &state, const byte *roundKey);

void AES128_Encrypt(const byte in[16], byte out[16], const std::vector<byte> &expandedKey);
void AES128_Decrypt(const byte in[16], byte out[16], const std::vector<byte> &expandedKey);

void AddPadding(std::vector<byte> &data);
bool RemovePadding(std::vector<byte> &data);

std::vector<byte> AES128_CBC_Encrypt(const std::vector<byte> &plaintext, const std::vector<byte> &key, const std::vector<byte> &iv);
std::vector<byte> AES128_CBC_Decrypt(const std::vector<byte> &ciphertext, const std::vector<byte> &key, const std::vector<byte> &iv);

std::vector<byte> AES128_CBC_Encrypt_NoPadding(const std::vector<byte> &plaintext, const std::vector<byte> &key, const std::vector<byte> &iv);
std::vector<byte> AES128_CBC_Decrypt_NoPadding(const std::vector<byte> &ciphertext, const std::vector<byte> &key, const std::vector<byte> &iv);

void run_all_tests();

#endif // AES_CORE_H