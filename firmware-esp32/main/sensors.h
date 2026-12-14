#ifndef IOT_SECURITY_SENSORS_H
#define IOT_SECURITY_SENSORS_H

#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_master.h"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "config.h"

struct SensorSample {
    int32_t temp_dht_x100;
    int32_t temp_therm_x100;
    int32_t humidity_x100;
    int32_t delta_temp_x100;
    int32_t accel_x_mg;
    int32_t accel_y_mg;
    int32_t accel_z_mg;
    int32_t g_mag_mg;
    bool temp_excursion;
    bool shock_detected;
    bool sensor_tamper;
    bool local_warning;
    bool dht_fault;
    bool ntc_fault;
    bool imu_fault;
};

class SensorsManager {
public:
    esp_err_t init(i2c_master_bus_handle_t i2c_bus, SemaphoreHandle_t i2c_mutex);

    // Called at 50 Hz (every 20 ms) on Core 1.
    void poll_imu_50hz();

    // Called every 2000 ms on Core 1: reads DHT11 + NTC, consumes IMU peak, runs fusion.
    SensorSample sample_and_fuse();

    void reset_tamper_latch();

private:
    struct RingEntry {
        float temp_dht;
        float temp_ntc;
        float delta;
        bool valid;
    };

    esp_err_t init_ntc_adc();
    esp_err_t init_imu();
    bool read_ntc_c(float *out_temp_c);
    void update_sensor_fusion(float temp_dht, float temp_ntc, bool probes_ok);

    i2c_master_dev_handle_t imu_dev_ = nullptr;
    SemaphoreHandle_t i2c_mutex_ = nullptr;
    bool imu_ready_ = false;

    void *adc_handle_ = nullptr;
    void *adc_cali_ = nullptr;
    bool adc_cali_enabled_ = false;

    // 50 Hz peak-hold state protected by spinlock.
    portMUX_TYPE imu_mux_ = portMUX_INITIALIZER_UNLOCKED;
    int32_t last_ax_mg_ = 0;
    int32_t last_ay_mg_ = 0;
    int32_t last_az_mg_ = 1000;
    int32_t g_mag_max_mg_ = 1000;

    // 6-sample ring buffer and baseline freeze state.
    RingEntry ring_[RING_BUFFER_SIZE] = {};
    uint32_t ring_idx_ = 0;
    uint32_t valid_count_ = 0;

    bool in_local_warning_ = false;
    bool tamper_latched_ = false;
    float frozen_dht_ref_ = 0.0f;
    float frozen_ntc_ref_ = 0.0f;
    int tamper_counter_ = 0;
    int fallback_counter_ = 0;
    int unfreeze_counter_ = 0;
    int dht_fault_cycles_ = 0;
    int ntc_fault_cycles_ = 0;
    int imu_fault_polls_ = 0;
    bool imu_fault_ = false;

    float last_good_dht_c_ = 4.0f;
    float last_good_hum_ = 48.0f;
};

#endif // IOT_SECURITY_SENSORS_H
