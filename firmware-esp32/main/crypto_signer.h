#ifndef IOT_SECURITY_CRYPTO_SIGNER_H
#define IOT_SECURITY_CRYPTO_SIGNER_H

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

class CryptoSigner {
public:
    esp_err_t init();

    const char *device_id() const { return device_id_; }
    const char *public_key_hex() const { return pubkey_hex_; }

    uint64_t next_seq();
    uint64_t current_seq() const { return seq_; }

    // Sign canonical JSON (excluding signature_ecdsa) with RFC 6979 secp256k1 ASN.1 DER hex.
    esp_err_t sign_canonical_json(
        const char *json_no_sig,
        size_t json_len,
        char *out_der_hex,
        size_t out_max_len
    );

private:
    esp_err_t init_device_id();
    esp_err_t init_keypair_nvs();
    esp_err_t init_seq_nvs();

    char device_id_[32] = {0};
    char pubkey_hex_[132] = {0};
    uint8_t privkey_[32] = {0};
    uint64_t seq_ = 0;
    uint64_t last_checkpoint_ = 0;
};

#endif // IOT_SECURITY_CRYPTO_SIGNER_H
