// A stand-in for long-running tools that are driven over stdin/stdout.
//
//   fake_server echo      copies stdin to stdout until stdin closes
//   fake_server stderr    writes two lines to stderr, then exits
//   fake_server exit N    exits with code N

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include <fcntl.h>
#include <io.h>

int main(int argc, char** argv) {
    _setmode(0, _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "echo") {
        // read() returns as soon as anything is available; fread would wait for
        // a full buffer.
        char buffer[4096];
        int count;
        while ((count = _read(0, buffer, sizeof(buffer))) > 0) {
            std::fwrite(buffer, 1, static_cast<std::size_t>(count), stdout);
            std::fflush(stdout);
        }
        return 0;
    }
    if (mode == "stderr") {
        std::cerr << "first problem\nsecond problem\n";
        return 0;
    }
    if (mode == "exit") return argc > 2 ? std::atoi(argv[2]) : 0;
    return 64;
}
