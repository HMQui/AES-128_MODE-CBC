# GCC
cmake -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=C:/msys64/ucrt64/bin/g++.exe ..
cmake --build .

# Clang
cmake -G "MinGW Makefiles" DCMAKE_CXX_COMPILER=C:/msys64/ucrt64/bin/clang++.exe .
cmake --build .

# MSVC 
cmake -G "Visual Studio 17 2022" ..
cmake --build . --config Release