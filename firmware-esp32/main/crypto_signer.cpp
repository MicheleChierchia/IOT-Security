#include "crypto_signer.h"
#include "config.h"

#include <stdio.h>
#include <string.h>

#include "esp_chip_info.h"
#include "esp_efuse.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "psa/crypto.h"

static const char *TAG = "crypto_signer";

static void bytes_to_hex(const uint8_t *in, size_t len, char *out, bool upper) {
    const char *fmt = upper ? "%02X" : "%02x";
    for (size_t i = 0; i < len; ++i) {
        sprintf(out + (i * 2), fmt, in[i]);
    }
    out[len * 2] = '\0';
}

static size_t encode_der_int(const uint8_t *val32, uint8_t *out) {
    size_t start = 0;
    while (start < 31 && val32[start] == 0x00) {
        start++;
    }
    bool need_pad = (val32[start] & 0x80) != 0;
    size_t len = (32 - start) + (need_pad ? 1 : 0);
    out[0] = 0x02;
    out[1] = static_cast<uint8_t>(len);
    size_t pos = 2;
    if (need_pad) {
        out[pos++] = 0x00;
    }
    memcpy(out + pos, val32 + start, 32 - start);
    return 2 + len;
}

static size_t rs64_to_der(const uint8_t *rs64, uint8_t *der_out) {
    uint8_t body[72];
    size_t r_len = encode_der_int(rs64, body);
    size_t s_len = encode_der_int(rs64 + 32, body + r_len);
    size_t total = r_len + s_len;
    der_out[0] = 0x30;
    der_out[1] = static_cast<uint8_t>(total);
    memcpy(der_out + 2, body, total);
    return 2 + total;
}

esp_err_t CryptoSigner::init() {
    if (psa_crypto_init() != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Errore psa_crypto_init");
        return ESP_FAIL;
    }

    esp_err_t err = init_device_id();
    if (err != ESP_OK) return err;

    err = init_keypair_nvs();
    if (err != ESP_OK) return err;

    return init_seq_nvs();
}

esp_err_t CryptoSigner::init_device_id() {
    uint8_t mac[6] = {0};
    esp_err_t err = esp_efuse_mac_get_default(mac);
    if (err != ESP_OK) return err;

    esp_chip_info_t chip_info = {};
    esp_chip_info(&chip_info);
    uint16_t rev = static_cast<uint16_t>(chip_info.revision);

    uint8_t buf[6 + 2 + 64] = {0};
    size_t seed_len = strlen(PUF_SEED_STR);
    if (seed_len > 64) seed_len = 64;
    memcpy(buf, mac, 6);
    memcpy(buf + 6, &rev, 2);
    memcpy(buf + 8, PUF_SEED_STR, seed_len);

    uint8_t digest[32] = {0};
    size_t hash_len = 0;
    if (psa_hash_compute(PSA_ALG_SHA_256, buf, 8 + seed_len, digest, sizeof(digest), &hash_len) != PSA_SUCCESS) {
        return ESP_FAIL;
    }

    char hex6[7] = {0};
    bytes_to_hex(digest, 3, hex6, true);
    snprintf(device_id_, sizeof(device_id_), "ESP32-NODE-0-%s", hex6);
    ESP_LOGI(TAG, "Hardware ID derivato (PUF): %s", device_id_);
    return ESP_OK;
}

esp_err_t CryptoSigner::init_keypair_nvs() {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;

    size_t key_len = sizeof(privkey_);
    err = nvs_get_blob(nvs, "ec_privkey", privkey_, &key_len);

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    psa_status_t st = PSA_ERROR_GENERIC_ERROR;

    if (err == ESP_OK && key_len == sizeof(privkey_)) {
        st = psa_import_key(&attr, privkey_, sizeof(privkey_), &key_id);
    }

    if (st != PSA_SUCCESS) {
        ESP_LOGI(TAG, "Generazione nuova chiave secp256k1 in NVS...");
        st = psa_generate_key(&attr, &key_id);
        if (st != PSA_SUCCESS) {
            nvs_close(nvs);
            ESP_LOGE(TAG, "psa_generate_key fallita: %d", (int)st);
            return ESP_FAIL;
        }
        size_t exported = 0;
        st = psa_export_key(key_id, privkey_, sizeof(privkey_), &exported);
        if (st != PSA_SUCCESS || exported != sizeof(privkey_)) {
            psa_destroy_key(key_id);
            nvs_close(nvs);
            return ESP_FAIL;
        }
        ESP_ERROR_CHECK(nvs_set_blob(nvs, "ec_privkey", privkey_, sizeof(privkey_)));
        ESP_ERROR_CHECK(nvs_commit(nvs));
    }

    uint8_t pub_raw[65] = {0};
    size_t pub_len = 0;
    st = psa_export_public_key(key_id, pub_raw, sizeof(pub_raw), &pub_len);
    psa_destroy_key(key_id);
    nvs_close(nvs);

    if (st != PSA_SUCCESS || pub_len != 65) {
        return ESP_FAIL;
    }

    bytes_to_hex(pub_raw, pub_len, pubkey_hex_, false);
    ESP_LOGI(TAG, "Chiave pubblica node-0 (inserire in .env): %s", pubkey_hex_);
    return ESP_OK;
}

esp_err_t CryptoSigner::init_seq_nvs() {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;

    uint64_t chk = 0;
    err = nvs_get_u64(nvs, "seq_chk", &chk);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        chk = 0;
    } else if (err != ESP_OK) {
        nvs_close(nvs);
        return err;
    }

    seq_ = chk + NVS_SEQ_CHECKPOINT_STEP;
    last_checkpoint_ = seq_;
    err = nvs_set_u64(nvs, "seq_chk", last_checkpoint_);
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);

    ESP_LOGI(TAG, "Contatore monotono inizializzato a seq=%llu", (unsigned long long)seq_);
    return err;
}

uint64_t CryptoSigner::next_seq() {
    seq_ += 1;
    if ((seq_ - last_checkpoint_) >= NVS_SEQ_CHECKPOINT_STEP) {
        nvs_handle_t nvs;
        if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs) == ESP_OK) {
            if (nvs_set_u64(nvs, "seq_chk", seq_) == ESP_OK) {
                nvs_commit(nvs);
                last_checkpoint_ = seq_;
            }
            nvs_close(nvs);
        }
    }
    return seq_;
}

esp_err_t CryptoSigner::sign_canonical_json(
    const char *json_no_sig,
    size_t json_len,
    char *out_der_hex,
    size_t out_max_len
) {
    uint8_t digest[32] = {0};
    size_t hash_len = 0;
    if (psa_hash_compute(
            PSA_ALG_SHA_256,
            reinterpret_cast<const uint8_t *>(json_no_sig),
            json_len,
            digest,
            sizeof(digest),
            &hash_len) != PSA_SUCCESS) {
        return ESP_FAIL;
    }

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256));

    psa_key_id_t key_id = 0;
    if (psa_import_key(&attr, privkey_, sizeof(privkey_), &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }

    uint8_t rs64[64] = {0};
    size_t sig_len = 0;
    psa_status_t st = psa_sign_hash(
        key_id,
        PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256),
        digest,
        sizeof(digest),
        rs64,
        sizeof(rs64),
        &sig_len
    );
    psa_destroy_key(key_id);

    if (st != PSA_SUCCESS || sig_len != 64) {
        return ESP_FAIL;
    }

    uint8_t der_sig[74] = {0};
    size_t der_len = rs64_to_der(rs64, der_sig);
    if ((der_len * 2 + 1) > out_max_len) {
        return ESP_FAIL;
    }

    bytes_to_hex(der_sig, der_len, out_der_hex, false);
    return ESP_OK;
}
