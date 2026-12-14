#ifndef IOT_SECURITY_CONFIG_H
#define IOT_SECURITY_CONFIG_H

#include <stdint.h>

// Demo vs Pharmaceutical Cold-Chain Thresholds (must match .env DEMO_MODE_THRESHOLDS)
#ifndef DEMO_MODE_THRESHOLDS
#define DEMO_MODE_THRESHOLDS 0
#endif

#if DEMO_MODE_THRESHOLDS
#define TEMP_MIN_VALID_C        18.0f
#define TEMP_MAX_VALID_C        26.0f
#else
#define TEMP_MIN_VALID_C        2.0f
#define TEMP_MAX_VALID_C        8.0f
#endif

// Hardware Pinout (ELEGOO ESP-32 - ADC1 only due to Wi-Fi ADC2 contention)
#define PIN_DHT11_DATA          18
#define PIN_NTC_ADC_GPIO        34
#define PIN_I2C_SDA             21
#define PIN_I2C_SCL             22
#define PIN_LED_GREEN           25
#define PIN_LED_RED             26
#define PIN_BUZZER_PWM          27

// I2C Bus v2 Configuration (shared by GY-6500 IMU and SSD1306 OLED via esp_lcd_new_panel_io_i2c_v2)
#define I2C_BUS_PORT            0
#define I2C_BUS_FREQ_HZ         100000  // Standard Mode 100 kHz (400000 optional for <=10 cm jumpers)
#define IMU_I2C_ADDR            0x68
#define IMU_WHO_AM_I_REG        0x75
#define IMU_EXPECTED_WHO_AM_I   0x70    // 0x70 for genuine MPU-6500 (GY-6500)
#define OLED_I2C_ADDR           0x3C

// NTC Steinhart-Hart B-Parameter Constants
#define NTC_R_FIXED_OHM         10000.0f
#define NTC_R_NOMINAL_OHM       10000.0f
#define NTC_T_NOMINAL_K         298.15f
#define NTC_BETA_K              3950.0f
#define NTC_VREF_MV             3300.0f
#define CALIBRATION_OFFSET_C    0.0f

// Sensor Fusion & Anti-Tampering Constants (v2.5)
#define SAMPLE_PERIOD_MS        2000
#define IMU_SAMPLE_PERIOD_MS    20      // 50 Hz
#define RING_BUFFER_SIZE        6       // 10 s effective window (t .. t-10s)
#define BUFFER_WARMUP_SAMPLES   6       // 10 s boot warm-up
#define TEMP_DELTA_WARNING_C    4.0f
#define TEMP_DELTA_UNFREEZE_C   2.5f
#define TEMP_DELTA_FALLBACK_C   6.0f
#define CONCORDANT_MOVE_C       1.0f
#define ASYMMETRIC_DRIFT_C      2.0f
#define STABLE_PROBE_MAX_C      0.5f
#define TAMPER_CONFIRM_CYCLES   5       // 10 s asymmetric drift
#define FALLBACK_TAMPER_CYCLES  8       // 16 s slow-ramp fallback (DeltaT > 6.0 C)
#define SENSOR_FAULT_TAMPER_CYCLES 3    // 6 s disconnessione/fault sensore -> tamper
#define IMU_POLL_FAULT_THRESHOLD   25   // 500 ms @ 50 Hz errori I2C IMU -> fault
#define UNFREEZE_CONSEC_CYCLES  2
#define SHOCK_THRESHOLD_G       2.2f
#define ALERT_RENOTIFY_MS       30000

// Network, Wi-Fi, SNTP LAN & MQTTS Topics (auto-loaded from root .env via env_config.h)
#if defined(__has_include)
#if __has_include("env_config.h")
#include "env_config.h"
#endif
#endif

#ifndef WIFI_SSID
#define WIFI_SSID               "IOT_COLDCHAIN_TEST"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS               "ChangeMeLocalTest!"
#endif
#ifndef WIFI_EAP_IDENTITY
#define WIFI_EAP_IDENTITY       ""
#endif
#ifndef WIFI_EAP_USER
#define WIFI_EAP_USER           ""
#endif
#ifndef WIFI_EAP_PASS
#define WIFI_EAP_PASS           ""
#endif
#ifndef LOCAL_NTP_SERVER
#define LOCAL_NTP_SERVER        "192.168.1.100"
#endif
#ifndef MQTT_BROKER_URI
#define MQTT_BROKER_URI         "mqtts://192.168.1.100:8883"
#endif
#ifndef MQTT_USER_STR
#define MQTT_USER_STR           "node-0"
#endif
#ifndef MQTT_PASS_STR
#define MQTT_PASS_STR           "Node0SecurePass2026!"
#endif
#define MQTT_TOPIC_TELEMETRY    "iot-security/ingress/telemetry"
#define MQTT_TOPIC_ALERTS       "iot-security/ingress/alerts"
#define MQTT_TOPIC_BREACH       "iot-security/notifications/breach"
#define MQTT_TOPIC_CONTROL      "iot-security/control/nodes"

// Identity, NVS Checkpointing & Canonical JSON
#ifndef NODE_ID_STR
#define NODE_ID_STR             "node-0"
#endif
#define BATCH_ID_STR            "BATCH-2026-BIO-098"
#define PUF_SEED_STR            "IOT-SEC-V25-PUF-SEED"
#define NVS_NAMESPACE           "iot_sec"
#define NVS_SEQ_CHECKPOINT_STEP 100
#define JSON_CANONICAL_BUF_SIZE 1024

#endif // IOT_SECURITY_CONFIG_H
