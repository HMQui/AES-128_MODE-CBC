#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>
#include <cstring>
#include "aes.h"

using byte = uint8_t;

void run_all_tests(const std::string &folder_path);

std::vector<byte> HexToBytes(const std::string &hex)
{
    if (hex.length() % 2 != 0)
        throw std::runtime_error("Hex string must have even length.");
    std::vector<byte> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2)
    {
        std::string byteString = hex.substr(i, 2);
        byte b = (byte)strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(b);
    }
    return bytes;
}

std::vector<byte> ReadFile(const std::string &filename)
{
    std::ifstream file(filename, std::ios::binary);
    if (!file)
        throw std::runtime_error("Unable to open input file: " + filename);
    return std::vector<byte>((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

void WriteFile(const std::string &filename, const std::vector<byte> &data)
{
    std::ofstream file(filename, std::ios::binary);
    if (!file)
        throw std::runtime_error("Unable to open output file: " + filename);
    file.write(reinterpret_cast<const char *>(data.data()), data.size());
}

int main(int argc, char *argv[])
{
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help")
    {
        std::cerr << "Usage: my_aes_tool <command> [options]" << std::endl;
        std::cerr << "Commands:" << std::endl;
        std::cerr << "  encrypt        Encrypt a file (requires --in --out --key-hex --iv-hex)" << std::endl;
        std::cerr << "  decrypt        Decrypt a file (requires --in --out --key-hex --iv-hex)" << std::endl;
        std::cerr << "  --kat <folder> Run KATs from .rsp files in folder" << std::endl;
        return 1;
    }

    if (args[0] == "--kat")
    {
        if (args.size() < 2)
        {
            std::cerr << "Error: --kat requires a folder path." << std::endl;
            return 1;
        }
        try
        {
            run_all_tests(args[1]);
            return 0;
        }
        catch (const std::exception &e)
        {
            std::cerr << "Error running KATs: " << e.what() << std::endl;
            return 1;
        }
    }

    std::string inFile, outFile, keyHex, ivHex;
    bool encryptMode = true;
    if (args[0] == "encrypt")
        encryptMode = true;
    else if (args[0] == "decrypt")
        encryptMode = false;
    else
    {
        std::cerr << "Unknown command '" << args[0] << "'. Use 'encrypt', 'decrypt', or '--kat'." << std::endl;
        return 1;
    }

    for (size_t i = 1; i < args.size(); ++i)
    {
        if (args[i] == "--in" && i + 1 < args.size())
            inFile = args[++i];
        else if (args[i] == "--out" && i + 1 < args.size())
            outFile = args[++i];
        else if (args[i] == "--key-hex" && i + 1 < args.size())
            keyHex = args[++i];
        else if (args[i] == "--iv-hex" && i + 1 < args.size())
            ivHex = args[++i];
    }

    if (inFile.empty() || outFile.empty() || keyHex.empty() || ivHex.empty())
    {
        std::cerr << "Missing required parameters (--in, --out, --key-hex, --iv-hex)." << std::endl;
        return 1;
    }

    try
    {
        std::vector<byte> key = HexToBytes(keyHex);
        std::vector<byte> iv = HexToBytes(ivHex);

        AESTool aes(key, iv);

        std::vector<byte> inputData = ReadFile(inFile);
        std::cout << "Read " << inputData.size() << " bytes from " << inFile << std::endl;

        std::vector<byte> outputData;
        if (encryptMode)
        {
            std::cout << "Encrypting..." << std::endl;
            outputData = aes.encrypt_cbc(inputData);
        }
        else
        {
            std::cout << "Decrypting..." << std::endl;
            outputData = aes.decrypt_cbc(inputData);
        }

        WriteFile(outFile, outputData);
        std::cout << "Wrote " << outputData.size() << " bytes to " << outFile << std::endl;
        std::cout << (encryptMode ? "Encryption successful!" : "Decryption successful!") << std::endl;
    }
    catch (const std::exception &e)
    {
        std::cerr << "ERROR: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}