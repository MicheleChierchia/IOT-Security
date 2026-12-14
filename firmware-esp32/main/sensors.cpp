#include "sensors.h"

#include <math.h>
#include <string.h>

#include "dht.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_log.h"

static const char *TAG = "sensors";

static constexpr uint8_t REG_PWR_MGMT_1   = 0x6B;
static constexpr uint8_t REG_ACCEL_CONFIG = 0x1C;
static constexpr uint8_t REG_ACCEL_XOUT_H = 0x3B;
static constexpr float ACCEL_LSB_PER_G    = 4096.0f; // +-8g full-scale

esp_err_t SensorsManager::init(i2c_master_bus_handle_t i2c_bus, SemaphoreHandle_t i2c_mutex) {
    i2c_mutex_ = i2c_mutex;

    esp_err_t err = init_ntc_adc();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Errore init ADC NTC: %s", esp_err_to_name(err));
        return err;
    }

    i2c_device_config_t dev_cfg = {};
    dev_cfg.dev_addr_length = I2C_ADDR_BIT_LEN_7;
    dev_cfg.device_address = IMU_I2C_ADDR;
    dev_cfg.scl_speed_hz = I2C_BUS_FREQ_HZ;
    err = i2c_master_bus_add_device(i2c_bus, &dev_cfg, &imu_dev_);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Errore aggiunta device IMU: %s", esp_err_to_name(err));
        return err;
    }

    err = init_imu();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "IMU GY-6500 non pronta all'avvio (%s)", esp_err_to_name(err));
    }
    return ESP_OK;
}

esp_err_t SensorsManager::init_ntc_adc() {
    adc_oneshot_unit_handle_t unit = nullptr;
    adc_oneshot_unit_init_cfg_t unit_cfg = {};
    unit_cfg.unit_id = ADC_UNIT_1;
    unit_cfg.clk_src = ADC_RTC_CLK_SRC_DEFAULT;
    unit_cfg.ulp_mode = ADC_ULP_MODE_DISABLE;
    esp_err_t err = adc_oneshot_new_unit(&unit_cfg, &unit);
    if (err != ESP_OK) return err;
    adc_handle_ = unit;

    adc_oneshot_chan_cfg_t chan_cfg = {};
    chan_cfg.atten = ADC_ATTEN_DB_12;
    chan_cfg.bitwidth = ADC_BITWIDTH_DEFAULT;
    err = adc_oneshot_config_channel(unit, ADC_CHANNEL_6, &chan_cfg); // GPIO34
    if (err != ESP_OK) return err;

    adc_cali_handle_t cali = nullptr;
    adc_cali_line_fitting_config_t cali_cfg = {};
    cali_cfg.unit_id = ADC_UNIT_1;
    cali_cfg.atten = ADC_ATTEN_DB_12;
    cali_cfg.bitwidth = ADC_BITWIDTH_DEFAULT;
    cali_cfg.default_vref = 1100;
    if (adc_cali_create_scheme_line_fitting(&cali_cfg, &cali) == ESP_OK) {
        adc_cali_ = cali;
        adc_cali_enabled_ = true;
    }
    return ESP_OK;
}

esp_err_t SensorsManager::init_imu() {
    if (xSemaphoreTake(i2c_mutex_, pdMS_TO_TICKS(50)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }

    uint8_t who_reg = IMU_WHO_AM_I_REG;
    uint8_t who_val = 0;
    esp_err_t err = i2c_master_transmit_receive(imu_dev_, &who_reg, 1, &who_val, 1, 20);
    if (err == ESP_OK) {
        if (who_val != IMU_EXPECTED_WHO_AM_I) {
            ESP_LOGE(TAG, "WHO_AM_I IMU=0x%02X atteso=0x%02X", who_val, IMU_EXPECTED_WHO_AM_I);
            xSemaphoreGive(i2c_mutex_);
            return ESP_ERR_INVALID_RESPONSE;
        }
        uint8_t wake_cmd[2] = {REG_PWR_MGMT_1, 0x00};
        err = i2c_master_transmit(imu_dev_, wake_cmd, sizeof(wake_cmd), 20);
        if (err == ESP_OK) {
            uint8_t cfg_cmd[2] = {REG_ACCEL_CONFIG, 0x10}; // +-8g
            err = i2c_master_transmit(imu_dev_, cfg_cmd, sizeof(cfg_cmd), 20);
        }
    }
    xSemaphoreGive(i2c_mutex_);

    imu_ready_ = (err == ESP_OK);
    imu_fault_ = !imu_ready_;
    imu_fault_polls_ = 0;
    if (imu_ready_) {
        ESP_LOGI(TAG, "GY-6500 inizializzato (WHO_AM_I=0x%02X)", who_val);
    }
    return err;
}

void SensorsManager::poll_imu_50hz() {
    if (!imu_ready_ || imu_dev_ == nullptr) {
        imu_fault_ = true;
        return;
    }
    if (xSemaphoreTake(i2c_mutex_, pdMS_TO_TICKS(15)) != pdTRUE) {
        return;
    }

    uint8_t reg = REG_ACCEL_XOUT_H;
    uint8_t raw[6] = {0};
    esp_err_t err = i2c_master_transmit_receive(imu_dev_, &reg, 1, raw, sizeof(raw), 10);
    xSemaphoreGive(i2c_mutex_);
    if (err != ESP_OK) {
        if (imu_fault_polls_ < IMU_POLL_FAULT_THRESHOLD) {
            imu_fault_polls_ += 1;
        }
        if (imu_fault_polls_ >= IMU_POLL_FAULT_THRESHOLD) {
            imu_fault_ = true;
        }
        return;
    }
    imu_fault_polls_ = 0;
    imu_fault_ = false;

    int16_t rx = static_cast<int16_t>((raw[0] << 8) | raw[1]);
    int16_t ry = static_cast<int16_t>((raw[2] << 8) | raw[3]);
    int16_t rz = static_cast<int16_t>((raw[4] << 8) | raw[5]);

    float ax_g = static_cast<float>(rx) / ACCEL_LSB_PER_G;
    float ay_g = static_cast<float>(ry) / ACCEL_LSB_PER_G;
    float az_g = static_cast<float>(rz) / ACCEL_LSB_PER_G;
    float g_mag = sqrtf(ax_g * ax_g + ay_g * ay_g + az_g * az_g);

    int32_t ax_mg = static_cast<int32_t>(lroundf(ax_g * 1000.0f));
    int32_t ay_mg = static_cast<int32_t>(lroundf(ay_g * 1000.0f));
    int32_t az_mg = static_cast<int32_t>(lroundf(az_g * 1000.0f));
    int32_t g_mg = static_cast<int32_t>(lroundf(g_mag * 1000.0f));

    portENTER_CRITICAL(&imu_mux_);
    last_ax_mg_ = ax_mg;
    last_ay_mg_ = ay_mg;
    last_az_mg_ = az_mg;
    if (g_mg > g_mag_max_mg_) {
        g_mag_max_mg_ = g_mg;
    }
    portEXIT_CRITICAL(&imu_mux_);
}

bool SensorsManager::read_ntc_c(float *out_temp_c) {
    auto unit = static_cast<adc_oneshot_unit_handle_t>(adc_handle_);
    int raw_sum = 0;
    for (int i = 0; i < 8; ++i) {
        int raw = 0;
        if (adc_oneshot_read(unit, ADC_CHANNEL_6, &raw) != ESP_OK) {
            return false;
        }
        raw_sum += raw;
    }
    int raw_avg = raw_sum / 8;
    if (raw_avg <= 10 || raw_avg >= 4085) {
        return false;
    }

    int mv = 0;
    if (adc_cali_enabled_) {
        auto cali = static_cast<adc_cali_handle_t>(adc_cali_);
        if (adc_cali_raw_to_voltage(cali, raw_avg, &mv) != ESP_OK) {
            return false;
        }
    } else {
        mv = (raw_avg * 3300) / 4095;
    }

    if (mv <= 100 || mv >= 3000) {
        return false;
    }

    float v_out = static_cast<float>(mv);
    float denom = (NTC_VREF_MV / v_out) - 1.0f;
    if (denom <= 0.01f) return false;
    float r_therm = NTC_R_FIXED_OHM / denom;
    if (r_therm <= 1.0f) return false;

    float inv_t = (1.0f / NTC_T_NOMINAL_K) + (1.0f / NTC_BETA_K) * logf(r_therm / NTC_R_NOMINAL_OHM);
    *out_temp_c = (1.0f / inv_t) - 273.15f + CALIBRATION_OFFSET_C;
    return true;
}

void SensorsManager::update_sensor_fusion(float temp_dht, float temp_ntc, bool probes_ok) {
    if (!probes_ok) return;

    float delta = fabsf(temp_dht - temp_ntc);

    // Push sample into 6-slot ring buffer before warm-up check.
    ring_[ring_idx_] = {.temp_dht = temp_dht, .temp_ntc = temp_ntc, .delta = delta, .valid = true};
    ring_idx_ = (ring_idx_ + 1) % RING_BUFFER_SIZE;
    if (valid_count_ < RING_BUFFER_SIZE) {
        valid_count_ += 1;
    }

    if (valid_count_ < BUFFER_WARMUP_SAMPLES) {
        return;
    }

    if (tamper_latched_) {
        return;
    }

    if (!in_local_warning_) {
        if (delta > TEMP_DELTA_WARNING_C) {
            in_local_warning_ = true;
            tamper_counter_ = 0;
            fallback_counter_ = 0;
            unfreeze_counter_ = 0;

            // Freeze most recent stable sample (delta <= 4.0 C), or oldest (t-10s) if all drifting.
            bool found_stable = false;
            for (uint32_t back = 1; back < RING_BUFFER_SIZE; ++back) {
                uint32_t idx = (ring_idx_ + RING_BUFFER_SIZE - 1 - back) % RING_BUFFER_SIZE;
                if (ring_[idx].valid && ring_[idx].delta <= TEMP_DELTA_WARNING_C) {
                    frozen_dht_ref_ = ring_[idx].temp_dht;
                    frozen_ntc_ref_ = ring_[idx].temp_ntc;
                    found_stable = true;
                    break;
                }
            }
            if (!found_stable) {
                uint32_t oldest_idx = ring_idx_ % RING_BUFFER_SIZE;
                frozen_dht_ref_ = ring_[oldest_idx].temp_dht;
                frozen_ntc_ref_ = ring_[oldest_idx].temp_ntc;
            }
            ESP_LOGW(TAG, "Ingresso LOCAL_WARNING: baseline congelata DHT=%.2f NTC=%.2f",
                     frozen_dht_ref_, frozen_ntc_ref_);
        }
        return;
    }

    // Fast anti-deadlock unfreeze: both probes moved concordantly > 1.0 C in same direction.
    float shift_dht = temp_dht - frozen_dht_ref_;
    float shift_ntc = temp_ntc - frozen_ntc_ref_;
    bool concordant_up = (shift_dht > CONCORDANT_MOVE_C) && (shift_ntc > CONCORDANT_MOVE_C);
    bool concordant_down = (shift_dht < -CONCORDANT_MOVE_C) && (shift_ntc < -CONCORDANT_MOVE_C);
    if (concordant_up || concordant_down) {
        in_local_warning_ = false;
        tamper_counter_ = 0;
        fallback_counter_ = 0;
        unfreeze_counter_ = 0;
        ESP_LOGI(TAG, "Uscita rapida LOCAL_WARNING per deriva concorde > 1.0 C");
        return;
    }

    if (delta <= TEMP_DELTA_UNFREEZE_C) {
        unfreeze_counter_ += 1;
        if (unfreeze_counter_ >= UNFREEZE_CONSEC_CYCLES) {
            in_local_warning_ = false;
            tamper_counter_ = 0;
            fallback_counter_ = 0;
            unfreeze_counter_ = 0;
            ESP_LOGI(TAG, "Uscita LOCAL_WARNING: DeltaT rientrato <= 2.5 C");
            return;
        }
    } else {
        unfreeze_counter_ = 0;
    }

    float abs_d_dht = fabsf(shift_dht);
    float abs_d_ntc = fabsf(shift_ntc);
    bool asymmetric = (abs_d_dht > ASYMMETRIC_DRIFT_C && abs_d_ntc < STABLE_PROBE_MAX_C) ||
                      (abs_d_ntc > ASYMMETRIC_DRIFT_C && abs_d_dht < STABLE_PROBE_MAX_C);
    tamper_counter_ = asymmetric ? (tamper_counter_ + 1) : 0;

    if (delta > TEMP_DELTA_FALLBACK_C) {
        fallback_counter_ += 1;
    } else {
        fallback_counter_ = 0;
    }

    if (tamper_counter_ >= TAMPER_CONFIRM_CYCLES || fallback_counter_ >= FALLBACK_TAMPER_CYCLES) {
        tamper_latched_ = true;
        ESP_LOGE(TAG, "LATCH local_sensor_tamper (tamper=%d fallback=%d delta=%.2f)",
                 tamper_counter_, fallback_counter_, delta);
    }
}

SensorSample SensorsManager::sample_and_fuse() {
    float temp_dht = last_good_dht_c_;
    float hum = last_good_hum_;
    bool dht_ok = (dht_read_float_data(DHT_TYPE_DHT11, static_cast<gpio_num_t>(PIN_DHT11_DATA), &hum, &temp_dht) == ESP_OK);
    if (dht_ok) {
        last_good_dht_c_ = temp_dht;
        last_good_hum_ = hum;
    }

    float temp_ntc = temp_dht;
    bool ntc_ok = read_ntc_c(&temp_ntc);

    dht_fault_cycles_ = dht_ok ? 0 : (dht_fault_cycles_ + 1);
    ntc_fault_cycles_ = ntc_ok ? 0 : (ntc_fault_cycles_ + 1);

    if (!tamper_latched_ &&
        (dht_fault_cycles_ >= SENSOR_FAULT_TAMPER_CYCLES ||
         ntc_fault_cycles_ >= SENSOR_FAULT_TAMPER_CYCLES ||
         imu_fault_)) {
        tamper_latched_ = true;
        ESP_LOGE(TAG, "LATCH local_sensor_tamper per disconnessione sensore (dht=%d ntc=%d imu=%d)",
                 dht_fault_cycles_, ntc_fault_cycles_, imu_fault_ ? 1 : 0);
    }

    update_sensor_fusion(temp_dht, temp_ntc, dht_ok && ntc_ok);

    int32_t ax_mg = 0, ay_mg = 0, az_mg = 1000, g_peak_mg = 1000;
    portENTER_CRITICAL(&imu_mux_);
    ax_mg = last_ax_mg_;
    ay_mg = last_ay_mg_;
    az_mg = last_az_mg_;
    g_peak_mg = g_mag_max_mg_;
    g_mag_max_mg_ = 0;
    portEXIT_CRITICAL(&imu_mux_);

    bool shock = g_peak_mg > static_cast<int32_t>(lroundf(SHOCK_THRESHOLD_G * 1000.0f));

    // Regola demo in aula: temperature reali lette e inviate in metrics, ma stato non guidato dalla sola soglia termica.
    bool temp_exc = false;
    /*
    if (!in_local_warning_ && !tamper_latched_ && ntc_ok) {
        if (temp_ntc < TEMP_MIN_VALID_C || temp_ntc > TEMP_MAX_VALID_C) {
            temp_exc = true;
        }
    }
    */

    SensorSample out = {
        .temp_dht_x100 = static_cast<int32_t>(lroundf(temp_dht * 100.0f)),
        .temp_therm_x100 = static_cast<int32_t>(lroundf(temp_ntc * 100.0f)),
        .humidity_x100 = static_cast<int32_t>(lroundf(hum * 100.0f)),
        .delta_temp_x100 = static_cast<int32_t>(lroundf(fabsf(temp_dht - temp_ntc) * 100.0f)),
        .accel_x_mg = ax_mg,
        .accel_y_mg = ay_mg,
        .accel_z_mg = az_mg,
        .g_mag_mg = g_peak_mg,
        .temp_excursion = temp_exc,
        .shock_detected = shock,
        .sensor_tamper = tamper_latched_,
        .local_warning = in_local_warning_,
        .dht_fault = !dht_ok,
        .ntc_fault = !ntc_ok,
        .imu_fault = imu_fault_,
    };
    return out;
}

void SensorsManager::reset_tamper_latch() {
    tamper_latched_ = false;
    in_local_warning_ = false;
    tamper_counter_ = 0;
    fallback_counter_ = 0;
    unfreeze_counter_ = 0;
    dht_fault_cycles_ = 0;
    ntc_fault_cycles_ = 0;
    imu_fault_polls_ = 0;
    ESP_LOGW(TAG, "Latch tamper resettato tramite comando autorizzato");
}
