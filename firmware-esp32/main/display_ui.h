#ifndef IOT_SECURITY_DISPLAY_UI_H
#define IOT_SECURITY_DISPLAY_UI_H

#include <stdbool.h>
#include <stdint.h>
#include "driver/i2c_master.h"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sensors.h"

enum UiState {
    UI_NOMINAL = 0,
    UI_LOCAL_WARNING = 1,
    UI_TAMPER_ALARM = 2,
    UI_CONSENSUS_BREACH = 3,
};

class DisplayUI {
public:
    esp_err_t init(i2c_master_bus_handle_t i2c_bus, SemaphoreHandle_t i2c_mutex);

    void set_breach(const char *tx_hash_hex);
    void clear_breach();

    // Update OLED rows using dirty-flag differential refresh (< 15 ms I2C mutex hold).
    void render(const SensorSample &sample, uint64_t seq);

    // Periodic tick (every 100 ms) for LEDs and buzzer state machine.
    void tick_indicators();

    UiState current_state() const { return state_; }

private:
    void draw_line_if_dirty(int row, const char *text, bool invert);

    SemaphoreHandle_t i2c_mutex_ = nullptr;
    void *panel_handle_ = nullptr;
    bool oled_ready_ = false;

    UiState state_ = UI_NOMINAL;
    bool breach_active_ = false;
    char breach_tx_short_[24] = {0};

    char prev_lines_[4][22] = {{0}};
    bool prev_invert_[4] = {false, false, false, false};
    uint8_t row_buf_[128] = {0};
    uint32_t tick_phase_ = 0;
};

#endif // IOT_SECURITY_DISPLAY_UI_H
