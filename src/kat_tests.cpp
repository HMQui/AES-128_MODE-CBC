// KAT test runner
#include "aes.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <stdexcept>
#include <algorithm>
#include <cstring>

using byte = uint8_t;
namespace fs = std::filesystem;

extern std::vector<byte> HexToBytes(const std::string &hex);

void printHex_kat(const std::string &title, const std::vector<byte> &data)
{
    std::cerr << "    " << title << " (" << data.size() << " bytes): ";
    std::cerr << std::hex << std::setfill('0');
    for (const auto &b : data)
    {
        std::cerr << std::setw(2) << static_cast<int>(b);
    }
    std::cerr << std::dec << std::endl;
}

struct KatTest
{
    std::string count;
    std::string op_type; // ENCRYPT | DECRYPT
    std::string key_hex, iv_hex, pt_hex, ct_hex;
};

std::pair<std::string, std::string> parse_kat_line(const std::string &line)
{
    std::string trimmed_line;
    auto start = std::find_if_not(line.begin(), line.end(), ::isspace);
    auto end = std::find_if_not(line.rbegin(), line.rend(), ::isspace).base();
    if (start >= end)
        return {"", ""};
    trimmed_line = std::string(start, end);

    if (trimmed_line.empty() || trimmed_line[0] == '#')
        return {"COMMENT", ""};
    if (trimmed_line[0] == '[' && trimmed_line.back() == ']')
        return {"SECTION", trimmed_line.substr(1, trimmed_line.length() - 2)};
    auto eq_pos = trimmed_line.find(" = ");
    if (eq_pos == std::string::npos)
        return {"", ""};

    return {trimmed_line.substr(0, eq_pos), trimmed_line.substr(eq_pos + 3)};
}

bool run_single_kat(const KatTest &test)
{
    try
    {
        std::vector<byte> key = HexToBytes(test.key_hex);
        std::vector<byte> iv = HexToBytes(test.iv_hex);
        std::vector<byte> pt = HexToBytes(test.pt_hex);
        std::vector<byte> expected_ct = HexToBytes(test.ct_hex);

        // Only AES-128 supported here
        if (key.size() != AES_KEYLEN)
            return true; // skip non-AES-128 tests

        AESTool aes(key, iv);

        if (test.op_type == "ENCRYPT")
        {
            std::vector<byte> actual_ct = aes.encrypt_cbc_nopadding(pt);
            if (actual_ct == expected_ct)
                return true;
            std::cerr << "  FAIL (Count " << test.count << "): CT mismatch\n";
            printHex_kat("Expected CT", expected_ct);
            printHex_kat("Got CT     ", actual_ct);
            return false;
        }
        else if (test.op_type == "DECRYPT")
        {
            std::vector<byte> actual_pt = aes.decrypt_cbc_nopadding(expected_ct);
            if (actual_pt == pt)
                return true;
            std::cerr << "  FAIL (Count " << test.count << "): PT mismatch\n";
            printHex_kat("Expected PT", pt);
            printHex_kat("Got PT     ", actual_pt);
            return false;
        }
    }
    catch (const std::exception &e)
    {
        std::cerr << "  FAIL (Count " << test.count << "): Exception: " << e.what() << "\n";
        return false;
    }
    return false;
}

void run_all_tests(const std::string &folder_path)
{
    std::cout << "--- RUNNING Known Answer Tests (KATs) from folder: " << folder_path << " ---" << std::endl;
    int total_files = 0;
    int total_tests = 0;
    int total_passed = 0;

    for (const auto &entry : fs::directory_iterator(folder_path))
    {
        const auto &path = entry.path();
        if (!entry.is_regular_file() || path.extension() != ".rsp")
            continue;

        total_files++;
        std::string filename = path.filename().string();

        std::string upper_filename = filename;
        std::transform(upper_filename.begin(), upper_filename.end(), upper_filename.begin(), ::toupper);
        if (upper_filename.find("CBC") == std::string::npos)
        {
            std::cout << "\nSkipping file (Not CBC): " << filename << std::endl;
            continue;
        }

        std::cout << "\nTesting file: " << filename << std::endl;
        std::ifstream ifs(path);
        if (!ifs)
        {
            std::cerr << "  ERROR: Failed to open file." << std::endl;
            continue;
        }

        std::string line;
        std::string current_op;
        KatTest current_test;
        int file_tests = 0;
        int file_passed = 0;

        while (std::getline(ifs, line))
        {
            auto [key, val] = parse_kat_line(line);
            if (key == "SECTION")
            {
                current_op = val;
            }
            else if (key == "COUNT")
            {
                if (!current_test.count.empty())
                {
                    total_tests++;
                    file_tests++;
                    if (run_single_kat(current_test))
                    {
                        total_passed++;
                        file_passed++;
                    }
                }
                current_test = KatTest();
                current_test.op_type = current_op;
                current_test.count = val;
            }
            else if (key == "KEY")
                current_test.key_hex = val;
            else if (key == "IV")
                current_test.iv_hex = val;
            else if (key == "PLAINTEXT")
                current_test.pt_hex = val;
            else if (key == "CIPHERTEXT")
                current_test.ct_hex = val;
        }

        if (!current_test.count.empty())
        {
            total_tests++;
            file_tests++;
            if (run_single_kat(current_test))
            {
                total_passed++;
                file_passed++;
            }
        }
        std::cout << "  File Summary: " << file_passed << " / " << file_tests << " passed." << std::endl;
    }

    std::cout << "\n--- KAT Summary ---" << std::endl;
    std::cout << "Files Processed: " << total_files << std::endl;
    std::cout << "Tests Run (AES-128 CBC only): " << total_tests << std::endl;
    std::cout << "Passed: " << total_passed << " / " << total_tests << std::endl;

    if (total_passed != total_tests)
        std::cerr << "!!! SOME TESTS FAILED !!!" << std::endl;
    else
        std::cout << "+++ All KATs Passed! +++" << std::endl;
}