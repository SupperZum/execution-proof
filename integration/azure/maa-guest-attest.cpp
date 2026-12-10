// SPDX-License-Identifier: Apache-2.0

#include <vector>
#include <AttestationClient.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

namespace {
class CheckpointLogger final : public attest::AttestationLogger {
public:
    void Log(const char *, LogLevel, const char *function, int, const char *format, ...) override {
        // Match literals from the pinned SDK. Never format or emit its arguments.
        if (strcmp(format, "Attestation URL - %s") == 0) {
            fputs("URL_READY\n", stderr);
        } else if (strcmp(format, "Retrieving OS Info") == 0) {
            fputs("OS_INFO\n", stderr);
        } else if (strcmp(format, "Retrieving Isolation Info") == 0) {
            fputs("ISOLATION_INFO\n", stderr);
        } else if (strcmp(format, "VCek cert received from IMDS successfully") == 0) {
            fputs("VCEK_RECEIVED\n", stderr);
        } else if (strcmp(function, "GetTpmInfo") == 0) {
            fputs("TPM_INFO\n", stderr);
        } else if (strcmp(function, "sendAttestationRequest") == 0 || strcmp(function, "SendRequest") == 0) {
            fputs("HTTP_REQUEST\n", stderr);
        } else if (strcmp(function, "ParseMaaResponse") == 0 || strcmp(function, "Decrypt") == 0) {
            fputs("RESPONSE_RECEIVED\n", stderr);
        }
    }
};

bool valid_nonce(const std::string &nonce) {
    return nonce.size() == 96 && nonce.find_first_not_of("0123456789abcdef") == std::string::npos;
}
}  // namespace

int main(int argc, char **argv) {
    if (argc != 3 || !valid_nonce(argv[2])) {
        return 2;
    }

    // Bound SDK I/O and retries below the preparation transport deadline.
    alarm(32);
    CheckpointLogger logger;
    AttestationClient *client = nullptr;
    if (!Initialize(&logger, &client) || client == nullptr) {
        return 3;
    }

    attest::ClientParameters params{};
    std::string payload = "{\"nonce\":\"" + std::string(argv[2]) + "\"}";
    params.version = CLIENT_PARAMS_VERSION;
    params.attestation_endpoint_url = reinterpret_cast<unsigned char *>(argv[1]);
    params.client_payload = reinterpret_cast<unsigned char *>(payload.data());
    unsigned char *token = nullptr;
    fputs("SDK_STARTED\n", stderr);
    auto status = client->Attest(params, &token);
    int result = 4;
    const int sdk_error = static_cast<int>(status.code_);
    if (sdk_error >= -33 && sdk_error < 0) {
        result = 64 - sdk_error;
    }
    if (status.code_ == attest::AttestationResult::ErrorCode::SUCCESS && token != nullptr) {
        constexpr size_t max_token = 64 * 1024;
        size_t bytes = strnlen(reinterpret_cast<const char *>(token), max_token + 1);
        if (bytes != 0 && bytes <= max_token && fwrite(token, 1, bytes, stdout) == bytes
            && fflush(stdout) == 0) {
            result = 0;
        }
    }
    if (token != nullptr) {
        client->Free(token);
    }
    Uninitialize();
    return result;
}
