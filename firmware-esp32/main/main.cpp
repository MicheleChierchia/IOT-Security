#include <stdio.h>
#include <string.h>
#include <time.h>

#include "driver/i2c_master.h"
#include "esp_eap_client.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mqtt_client.h"
#include "nvs_flash.h"

#include "config.h"
#include "crypto_signer.h"
#include "display_ui.h"
#include "sensors.h"

static const char *TAG = "main";

#ifdef HAS_EMBEDDED_CA_CERT
// Embedded CA certificate from distributed-nodes/certs/ca.crt.
extern const char ca_cert_pem_start[] asm("_binary_ca_crt_start");
extern const char ca_cert_pem_end[] asm("_binary_ca_crt_end");
#endif

static EventGroupHandle_t s_net_events = nullptr;
static constexpr int WIFI_CONNECTED_BIT = BIT0;

static CryptoSigner s_signer;
static SensorsManager s_sensors;
static DisplayUI s_ui;
static esp_mqtt_client_handle_t s_mqtt_client = nullptr;
static volatile bool s_mqtt_connected = false;
static char s_json_buf[JSON_CANONICAL_BUF_SIZE];

static void wifi_event_handler(
    void * /*arg*/,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data
) {
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        auto *disc = static_cast<wifi_event_sta_disconnected_t *>(event_data);
        ESP_LOGW(TAG, "Wi-Fi disconnesso (reason=%d), riconnessione...", disc ? disc->reason : -1);
        xEventGroupClearBits(s_net_events, WIFI_CONNECTED_BIT);
        esp_wifi_connect();
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        auto *got_ip = static_cast<ip_event_got_ip_t *>(event_data);
        ESP_LOGI(TAG, "Wi-Fi connesso, IP: " IPSTR, IP2STR(&got_ip->ip_info.ip));
        xEventGroupSetBits(s_net_events, WIFI_CONNECTED_BIT);
    }
}

static bool extract_json_str(const char *json, size_t json_len, const char *key, char *out, size_t out_max) {
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = static_cast<const char *>(memmem(json, json_len, pat, strlen(pat)));
    if (!p) return false;
    p += strlen(pat);
    size_t rem = json_len - static_cast<size_t>(p - json);
    const char *end = static_cast<const char *>(memchr(p, '"', rem));
    if (!end) return false;
    size_t vlen = static_cast<size_t>(end - p);
    if (vlen >= out_max) vlen = out_max - 1;
    memcpy(out, p, vlen);
    out[vlen] = '\0';
    return true;
}

static void handle_mqtt_message(const char *topic, int topic_len, const char *data, int data_len) {
    if (strncmp(topic, MQTT_TOPIC_BREACH, topic_len) == 0) {
        char tx_str[80] = {0};
        bool has_tx = extract_json_str(data, static_cast<size_t>(data_len), "tx_hash", tx_str, sizeof(tx_str));
        s_ui.set_breach(has_tx ? tx_str : nullptr);
        ESP_LOGE(TAG, "CONSENSUS_BREACH ricevuto on-chain: %s", has_tx ? tx_str : "N/A");
    } else if (strncmp(topic, MQTT_TOPIC_CONTROL, topic_len) == 0) {
        char target[32] = {0};
        char cmd[32] = {0};
        if (extract_json_str(data, static_cast<size_t>(data_len), "target_node", target, sizeof(target)) &&
            extract_json_str(data, static_cast<size_t>(data_len), "command", cmd, sizeof(cmd)) &&
            strcmp(target, NODE_ID_STR) == 0 &&
            strcmp(cmd, "RESET_TAMPER") == 0) {
            s_sensors.reset_tamper_latch();
            s_ui.clear_breach();
        }
    }
}

static void mqtt_event_handler(
    void * /*handler_args*/,
    esp_event_base_t /*base*/,
    int32_t event_id,
    void *event_data
) {
    auto *event = static_cast<esp_mqtt_event_handle_t>(event_data);
    switch (static_cast<esp_mqtt_event_id_t>(event_id)) {
        case MQTT_EVENT_CONNECTED:
            s_mqtt_connected = true;
            esp_mqtt_client_subscribe(s_mqtt_client, MQTT_TOPIC_BREACH, 1);
            esp_mqtt_client_subscribe(s_mqtt_client, MQTT_TOPIC_CONTROL, 1);
            ESP_LOGI(TAG, "MQTTS connesso e sottoscritto");
            break;
        case MQTT_EVENT_DISCONNECTED:
            s_mqtt_connected = false;
            break;
        case MQTT_EVENT_DATA:
            handle_mqtt_message(event->topic, event->topic_len, event->data, event->data_len);
            break;
        default:
            break;
    }
}

static void network_sntp_mqtt_task(void * /*param*/) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, nullptr));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, nullptr));

    wifi_config_t wifi_cfg = {};
    snprintf(reinterpret_cast<char *>(wifi_cfg.sta.ssid), sizeof(wifi_cfg.sta.ssid), "%s", WIFI_SSID);
    wifi_cfg.sta.pmf_cfg.capable = true;
    wifi_cfg.sta.pmf_cfg.required = false;
    bool use_eap = (strlen(WIFI_EAP_USER) > 0);
    if (!use_eap) {
        snprintf(reinterpret_cast<char *>(wifi_cfg.sta.password), sizeof(wifi_cfg.sta.password), "%s", WIFI_PASS);
        wifi_cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    }
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg));
    if (use_eap) {
        const char *eap_id = (strlen(WIFI_EAP_IDENTITY) > 0) ? WIFI_EAP_IDENTITY : WIFI_EAP_USER;
        ESP_ERROR_CHECK(esp_eap_client_set_identity(
            reinterpret_cast<const uint8_t *>(eap_id), static_cast<int>(strlen(eap_id))));
        ESP_ERROR_CHECK(esp_eap_client_set_username(
            reinterpret_cast<const uint8_t *>(WIFI_EAP_USER), static_cast<int>(strlen(WIFI_EAP_USER))));
        ESP_ERROR_CHECK(esp_eap_client_set_password(
            reinterpret_cast<const uint8_t *>(WIFI_EAP_PASS), static_cast<int>(strlen(WIFI_EAP_PASS))));
        ESP_ERROR_CHECK(esp_wifi_sta_enterprise_enable());
        ESP_LOGI(TAG, "Avvio Wi-Fi Enterprise (EAP) SSID=%s user=%s", WIFI_SSID, WIFI_EAP_USER);
    } else {
        ESP_LOGI(TAG, "Avvio Wi-Fi WPA2-PSK SSID=%s", WIFI_SSID);
    }
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    xEventGroupWaitBits(s_net_events, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE, portMAX_DELAY);

    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, LOCAL_NTP_SERVER);
    esp_sntp_init();
    while (sntp_get_sync_status() != SNTP_SYNC_STATUS_COMPLETED) {
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    ESP_LOGI(TAG, "SNTP sincronizzato con %s", LOCAL_NTP_SERVER);

    esp_mqtt_client_config_t mqtt_cfg = {};
    mqtt_cfg.broker.address.uri = MQTT_BROKER_URI;
#ifdef HAS_EMBEDDED_CA_CERT
    mqtt_cfg.broker.verification.certificate = ca_cert_pem_start;
#endif
    mqtt_cfg.credentials.username = MQTT_USER_STR;
    mqtt_cfg.credentials.authentication.password = MQTT_PASS_STR;

    s_mqtt_client = esp_mqtt_client_init(&mqtt_cfg);
    esp_mqtt_client_register_event(s_mqtt_client, MQTT_EVENT_ANY, mqtt_event_handler, nullptr);
    esp_mqtt_client_start(s_mqtt_client);

    vTaskDelete(nullptr);
}

static void imu_50hz_task(void * /*param*/) {
    TickType_t last_wake = xTaskGetTickCount();
    const TickType_t period = pdMS_TO_TICKS(IMU_SAMPLE_PERIOD_MS);
    while (true) {
        s_sensors.poll_imu_50hz();
        vTaskDelayUntil(&last_wake, period);
    }
}

static void ui_tick_task(void * /*param*/) {
    TickType_t last_wake = xTaskGetTickCount();
    const TickType_t period = pdMS_TO_TICKS(100);
    while (true) {
        s_ui.tick_indicators();
        vTaskDelayUntil(&last_wake, period);
    }
}

static void publish_signed_payload(const char *topic, const char *unsigned_fmt_prefix, const char *unsigned_fmt_suffix) {
    char unsigned_buf[JSON_CANONICAL_BUF_SIZE];
    int ulen = snprintf(unsigned_buf, sizeof(unsigned_buf), "{%s,%s}", unsigned_fmt_prefix, unsigned_fmt_suffix);
    if (ulen <= 0 || ulen >= static_cast<int>(sizeof(unsigned_buf))) return;

    char sig_hex[160] = {0};
    if (s_signer.sign_canonical_json(unsigned_buf, static_cast<size_t>(ulen), sig_hex, sizeof(sig_hex)) != ESP_OK) {
        ESP_LOGE(TAG, "Errore firma ECDSA payload");
        return;
    }

    int flen = snprintf(
        s_json_buf,
        sizeof(s_json_buf),
        "{%s,\"signature_ecdsa\":\"%s\",%s}",
        unsigned_fmt_prefix,
        sig_hex,
        unsigned_fmt_suffix
    );
    if (flen > 0 && flen < static_cast<int>(sizeof(s_json_buf)) && s_mqtt_connected && s_mqtt_client) {
        esp_mqtt_client_publish(s_mqtt_client, topic, s_json_buf, flen, 1, 0);
    }
}

static void sensing_fusion_crypto_task(void * /*param*/) {
    TickType_t last_wake = xTaskGetTickCount();
    const TickType_t period = pdMS_TO_TICKS(SAMPLE_PERIOD_MS);
    bool prev_tamper = false;
    TickType_t last_alert_tick = 0;

    while (true) {
        vTaskDelayUntil(&last_wake, period);
        SensorSample s = s_sensors.sample_and_fuse();
        uint64_t seq = s_signer.next_seq();
        int64_t now_ts = static_cast<int64_t>(time(nullptr));

        s_ui.render(s, seq);

        ESP_LOGI(TAG,
                 "seq=%llu T_dht=%.2fC T_ntc=%.2fC dT=%.2fC G=%.2fg shock=%d tamper=%d mqtt=%d",
                 (unsigned long long)seq,
                 s.temp_dht_x100 / 100.0,
                 s.temp_therm_x100 / 100.0,
                 s.delta_temp_x100 / 100.0,
                 s.g_mag_mg / 1000.0,
                 s.shock_detected ? 1 : 0,
                 s.sensor_tamper ? 1 : 0,
                 s_mqtt_connected ? 1 : 0);
        if (s.shock_detected) {
            ESP_LOGW(TAG, "SHOCK rilevato: G=%.2fg (> %.2fg)", s.g_mag_mg / 1000.0, SHOCK_THRESHOLD_G);
        }

        // Alphabetical canonical keys at every level for TELEMETRY.
        char prefix[700];
        char suffix[64];
        snprintf(
            prefix,
            sizeof(prefix),
            "\"batch_id\":\"%s\",\"device_id\":\"%s\","
            "\"local_flags\":{\"sensor_tamper\":%s,\"shock_detected\":%s,\"temp_excursion\":%s},"
            "\"metrics\":{\"accel_x_mg\":%ld,\"accel_y_mg\":%ld,\"accel_z_mg\":%ld,"
            "\"delta_temp_x100\":%ld,\"g_mag_mg\":%ld,\"humidity_x100\":%ld,"
            "\"temp_dht_x100\":%ld,\"temp_therm_x100\":%ld},"
            "\"msg_type\":\"TELEMETRY\",\"node_id\":\"%s\",\"seq\":%llu",
            BATCH_ID_STR,
            s_signer.device_id(),
            s.sensor_tamper ? "true" : "false",
            s.shock_detected ? "true" : "false",
            s.temp_excursion ? "true" : "false",
            (long)s.accel_x_mg,
            (long)s.accel_y_mg,
            (long)s.accel_z_mg,
            (long)s.delta_temp_x100,
            (long)s.g_mag_mg,
            (long)s.humidity_x100,
            (long)s.temp_dht_x100,
            (long)s.temp_therm_x100,
            NODE_ID_STR,
            (unsigned long long)seq
        );
        snprintf(suffix, sizeof(suffix), "\"timestamp\":%lld", (long long)now_ts);
        publish_signed_payload(MQTT_TOPIC_TELEMETRY, prefix, suffix);

        TickType_t now_tick = xTaskGetTickCount();
        bool alert_due = s.sensor_tamper &&
                         (!prev_tamper || (now_tick - last_alert_tick) >= pdMS_TO_TICKS(ALERT_RENOTIFY_MS));
        if (alert_due) {
            uint64_t alert_seq = s_signer.next_seq();
            char a_prefix[400];
            snprintf(
                a_prefix,
                sizeof(a_prefix),
                "\"alert_reason\":\"DIFFERENTIAL_SENSOR_TAMPER\",\"batch_id\":\"%s\",\"device_id\":\"%s\","
                "\"metrics\":{\"delta_temp_x100\":%ld,\"temp_dht_x100\":%ld,\"temp_therm_x100\":%ld},"
                "\"msg_type\":\"ALERT\",\"node_id\":\"%s\",\"seq\":%llu",
                BATCH_ID_STR,
                s_signer.device_id(),
                (long)s.delta_temp_x100,
                (long)s.temp_dht_x100,
                (long)s.temp_therm_x100,
                NODE_ID_STR,
                (unsigned long long)alert_seq
            );
            publish_signed_payload(MQTT_TOPIC_ALERTS, a_prefix, suffix);
            last_alert_tick = now_tick;
        }
        prev_tamper = s.sensor_tamper;
    }
}

extern "C" void app_main(void) {
    esp_err_t nvs_err = nvs_flash_init();
    if (nvs_err == ESP_ERR_NVS_NO_FREE_PAGES || nvs_err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_err);
    ESP_ERROR_CHECK(s_signer.init());

    s_net_events = xEventGroupCreate();
    SemaphoreHandle_t i2c_mutex = xSemaphoreCreateMutex();

    i2c_master_bus_config_t bus_cfg = {};
    bus_cfg.i2c_port = I2C_BUS_PORT;
    bus_cfg.sda_io_num = static_cast<gpio_num_t>(PIN_I2C_SDA);
    bus_cfg.scl_io_num = static_cast<gpio_num_t>(PIN_I2C_SCL);
    bus_cfg.clk_source = I2C_CLK_SRC_DEFAULT;
    bus_cfg.glitch_ignore_cnt = 7;
    bus_cfg.flags.enable_internal_pullup = true;
    i2c_master_bus_handle_t i2c_bus = nullptr;
    ESP_ERROR_CHECK(i2c_new_master_bus(&bus_cfg, &i2c_bus));

    ESP_ERROR_CHECK(s_sensors.init(i2c_bus, i2c_mutex));
    s_ui.init(i2c_bus, i2c_mutex);

    xTaskCreatePinnedToCore(network_sntp_mqtt_task, "net_sntp_mqtt", 6144, nullptr, 5, nullptr, 0);
    xTaskCreatePinnedToCore(imu_50hz_task, "imu_50hz", 3072, nullptr, 6, nullptr, 1);
    xTaskCreatePinnedToCore(ui_tick_task, "ui_tick", 2048, nullptr, 3, nullptr, 1);
    xTaskCreatePinnedToCore(sensing_fusion_crypto_task, "sensing_crypto", 8192, nullptr, 5, nullptr, 1);
}
