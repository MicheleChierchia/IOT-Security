#include "display_ui.h"
#include "config.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_idf_version.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_vendor.h"
#include "esp_log.h"

static const char *TAG = "display_ui";

// Compact 5x7 font for uppercase/symbols (ASCII 0x20..0x5F, lowercase folded to upper).
static const uint8_t FONT5X7_32_95[][5] = {
    {0x00,0x00,0x00,0x00,0x00}, // ' '
    {0x00,0x00,0x5F,0x00,0x00}, // '!'
    {0x00,0x07,0x00,0x07,0x00}, // '"'
    {0x14,0x7F,0x14,0x7F,0x14}, // '#'
    {0x24,0x2A,0x7F,0x2A,0x12}, // '$'
    {0x23,0x13,0x08,0x64,0x62}, // '%'
    {0x36,0x49,0x55,0x22,0x50}, // '&'
    {0x00,0x05,0x03,0x00,0x00}, // '''
    {0x00,0x1C,0x22,0x41,0x00}, // '('
    {0x00,0x41,0x22,0x1C,0x00}, // ')'
    {0x14,0x08,0x3E,0x08,0x14}, // '*'
    {0x08,0x08,0x3E,0x08,0x08}, // '+'
    {0x00,0x50,0x30,0x00,0x00}, // ','
    {0x08,0x08,0x08,0x08,0x08}, // '-'
    {0x00,0x60,0x60,0x00,0x00}, // '.'
    {0x20,0x10,0x08,0x04,0x02}, // '/'
    {0x3E,0x51,0x49,0x45,0x3E}, // '0'
    {0x00,0x42,0x7F,0x40,0x00}, // '1'
    {0x42,0x61,0x51,0x49,0x46}, // '2'
    {0x21,0x41,0x45,0x4B,0x31}, // '3'
    {0x18,0x14,0x12,0x7F,0x10}, // '4'
    {0x27,0x45,0x45,0x45,0x39}, // '5'
    {0x3C,0x4A,0x49,0x49,0x30}, // '6'
    {0x01,0x71,0x09,0x05,0x03}, // '7'
    {0x36,0x49,0x49,0x49,0x36}, // '8'
    {0x06,0x49,0x49,0x29,0x1E}, // '9'
    {0x00,0x36,0x36,0x00,0x00}, // ':'
    {0x00,0x56,0x36,0x00,0x00}, // ';'
    {0x08,0x14,0x22,0x41,0x00}, // '<'
    {0x14,0x14,0x14,0x14,0x14}, // '='
    {0x00,0x41,0x22,0x14,0x08}, // '>'
    {0x02,0x01,0x51,0x09,0x06}, // '?'
    {0x32,0x49,0x79,0x41,0x3E}, // '@'
    {0x7E,0x11,0x11,0x11,0x7E}, // 'A'
    {0x7F,0x49,0x49,0x49,0x36}, // 'B'
    {0x3E,0x41,0x41,0x41,0x22}, // 'C'
    {0x7F,0x41,0x41,0x22,0x1C}, // 'D'
    {0x7F,0x49,0x49,0x49,0x41}, // 'E'
    {0x7F,0x09,0x09,0x09,0x01}, // 'F'
    {0x3E,0x41,0x49,0x49,0x7A}, // 'G'
    {0x7F,0x08,0x08,0x08,0x7F}, // 'H'
    {0x00,0x41,0x7F,0x41,0x00}, // 'I'
    {0x20,0x40,0x41,0x3F,0x01}, // 'J'
    {0x7F,0x08,0x14,0x22,0x41}, // 'K'
    {0x7F,0x40,0x40,0x40,0x40}, // 'L'
    {0x7F,0x02,0x0C,0x02,0x7F}, // 'M'
    {0x7F,0x04,0x08,0x10,0x7F}, // 'N'
    {0x3E,0x41,0x41,0x41,0x3E}, // 'O'
    {0x7F,0x09,0x09,0x09,0x06}, // 'P'
    {0x3E,0x41,0x51,0x21,0x5E}, // 'Q'
    {0x7F,0x09,0x19,0x29,0x46}, // 'R'
    {0x46,0x49,0x49,0x49,0x31}, // 'S'
    {0x01,0x01,0x7F,0x01,0x01}, // 'T'
    {0x3F,0x40,0x40,0x40,0x3F}, // 'U'
    {0x1F,0x20,0x40,0x20,0x1F}, // 'V'
    {0x3F,0x40,0x38,0x40,0x3F}, // 'W'
    {0x63,0x14,0x08,0x14,0x63}, // 'X'
    {0x07,0x08,0x70,0x08,0x07}, // 'Y'
    {0x61,0x51,0x49,0x45,0x43}, // 'Z'
    {0x00,0x7F,0x41,0x41,0x00}, // '['
    {0x02,0x04,0x08,0x10,0x20}, // '\'
    {0x00,0x41,0x41,0x7F,0x00}, // ']'
    {0x04,0x02,0x01,0x02,0x04}, // '^'
    {0x40,0x40,0x40,0x40,0x40}, // '_'
};

static void set_buzzer(bool on) {
    ledc_set_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0, on ? 128 : 0);
    ledc_update_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0);
}

esp_err_t DisplayUI::init(i2c_master_bus_handle_t i2c_bus, SemaphoreHandle_t i2c_mutex) {
    i2c_mutex_ = i2c_mutex;

    gpio_config_t led_cfg = {};
    led_cfg.pin_bit_mask = (1ULL << PIN_LED_GREEN) | (1ULL << PIN_LED_RED);
    led_cfg.mode = GPIO_MODE_OUTPUT;
    led_cfg.pull_up_en = GPIO_PULLUP_DISABLE;
    led_cfg.pull_down_en = GPIO_PULLDOWN_DISABLE;
    led_cfg.intr_type = GPIO_INTR_DISABLE;
    gpio_config(&led_cfg);
    gpio_set_level(static_cast<gpio_num_t>(PIN_LED_GREEN), 1);
    gpio_set_level(static_cast<gpio_num_t>(PIN_LED_RED), 0);

    ledc_timer_config_t timer_cfg = {};
    timer_cfg.speed_mode = LEDC_LOW_SPEED_MODE;
    timer_cfg.duty_resolution = LEDC_TIMER_8_BIT;
    timer_cfg.timer_num = LEDC_TIMER_0;
    timer_cfg.freq_hz = 2000;
    timer_cfg.clk_cfg = LEDC_AUTO_CLK;
    ledc_timer_config(&timer_cfg);

    ledc_channel_config_t chan_cfg = {};
    chan_cfg.gpio_num = PIN_BUZZER_PWM;
    chan_cfg.speed_mode = LEDC_LOW_SPEED_MODE;
    chan_cfg.channel = LEDC_CHANNEL_0;
    chan_cfg.timer_sel = LEDC_TIMER_0;
    chan_cfg.duty = 0;
    chan_cfg.hpoint = 0;
    ledc_channel_config(&chan_cfg);

    esp_lcd_panel_io_handle_t io_handle = nullptr;
    esp_lcd_panel_io_i2c_config_t io_cfg = {};
    io_cfg.dev_addr = OLED_I2C_ADDR;
    io_cfg.scl_speed_hz = I2C_BUS_FREQ_HZ;
    io_cfg.control_phase_bytes = 1;
    io_cfg.dc_bit_offset = 6;
    io_cfg.lcd_cmd_bits = 8;
    io_cfg.lcd_param_bits = 8;
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(6, 0, 0)
    esp_err_t err = esp_lcd_new_panel_io_i2c(i2c_bus, &io_cfg, &io_handle);
#else
    esp_err_t err = esp_lcd_new_panel_io_i2c_v2(i2c_bus, &io_cfg, &io_handle);
#endif
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "OLED I2C v2 IO init fallita: %s", esp_err_to_name(err));
        return err;
    }

    esp_lcd_panel_handle_t panel = nullptr;
    esp_lcd_panel_dev_config_t panel_cfg = {};
    panel_cfg.reset_gpio_num = GPIO_NUM_NC;
    panel_cfg.bits_per_pixel = 1;
    err = esp_lcd_new_panel_ssd1306(io_handle, &panel_cfg, &panel);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "SSD1306 panel init fallita: %s", esp_err_to_name(err));
        return err;
    }

    if (xSemaphoreTake(i2c_mutex_, pdMS_TO_TICKS(100)) == pdTRUE) {
        esp_lcd_panel_reset(panel);
        esp_lcd_panel_init(panel);
        esp_lcd_panel_mirror(panel, true, true);
        esp_lcd_panel_disp_on_off(panel, true);
        uint8_t blank[128] = {0};
        for (int p = 0; p < 8; ++p) {
            esp_lcd_panel_draw_bitmap(panel, 0, p * 8, 128, (p + 1) * 8, blank);
        }
        xSemaphoreGive(i2c_mutex_);
    }

    panel_handle_ = panel;
    oled_ready_ = true;
    ESP_LOGI(TAG, "SSD1306 inizializzato via esp_lcd_new_panel_io_i2c_v2");
    return ESP_OK;
}

void DisplayUI::set_breach(const char *tx_hash_hex) {
    breach_active_ = true;
    if (tx_hash_hex && strlen(tx_hash_hex) >= 12) {
        snprintf(breach_tx_short_, sizeof(breach_tx_short_), "TX:%.10s..", tx_hash_hex);
    } else {
        snprintf(breach_tx_short_, sizeof(breach_tx_short_), "TX:CONFIRMED");
    }
}

void DisplayUI::clear_breach() {
    breach_active_ = false;
    breach_tx_short_[0] = '\0';
}

void DisplayUI::draw_line_if_dirty(int row, const char *text, bool invert) {
    if (!oled_ready_ || row < 0 || row >= 4) return;
    if (strncmp(prev_lines_[row], text, 21) == 0 && prev_invert_[row] == invert) {
        return;
    }

    memset(row_buf_, invert ? 0xFF : 0x00, sizeof(row_buf_));
    size_t len = strlen(text);
    if (len > 21) len = 21;

    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(toupper(static_cast<unsigned char>(text[i])));
        if (c < 0x20 || c > 0x5F) c = ' ';
        const uint8_t *glyph = FONT5X7_32_95[c - 0x20];
        for (int col = 0; col < 5; ++col) {
            uint8_t px = glyph[col];
            row_buf_[i * 6 + col] = invert ? static_cast<uint8_t>(~px) : px;
        }
    }

    if (xSemaphoreTake(i2c_mutex_, pdMS_TO_TICKS(15)) == pdTRUE) {
        int y0 = row * 16;
        esp_lcd_panel_draw_bitmap(
            static_cast<esp_lcd_panel_handle_t>(panel_handle_),
            0, y0, 128, y0 + 8, row_buf_
        );
        xSemaphoreGive(i2c_mutex_);
        snprintf(prev_lines_[row], sizeof(prev_lines_[row]), "%.21s", text);
        prev_invert_[row] = invert;
    }
}

void DisplayUI::render(const SensorSample &sample, uint64_t seq) {
    if (breach_active_) {
        state_ = UI_CONSENSUS_BREACH;
    } else if (sample.sensor_tamper) {
        state_ = UI_TAMPER_ALARM;
    } else if (sample.local_warning || sample.shock_detected || sample.temp_excursion) {
        state_ = UI_LOCAL_WARNING;
    } else {
        state_ = UI_NOMINAL;
    }

    char l0[48], l1[48], l2[48], l3[48];
    snprintf(l0, sizeof(l0), "D:%2ld.%02ldC N:%2ld.%02ldC",
             (long)(sample.temp_dht_x100 / 100), (long)(labs(sample.temp_dht_x100) % 100),
             (long)(sample.temp_therm_x100 / 100), (long)(labs(sample.temp_therm_x100) % 100));
    snprintf(l1, sizeof(l1), "G:%ld.%02ldg DT:%ld.%02ldC",
             (long)(sample.g_mag_mg / 1000), (long)((sample.g_mag_mg % 1000) / 10),
             (long)(sample.delta_temp_x100 / 100), (long)(sample.delta_temp_x100 % 100));

    bool inv2 = false;
    if (state_ == UI_CONSENSUS_BREACH) {
        snprintf(l2, sizeof(l2), "COMPROMISED ON-CHAIN");
        snprintf(l3, sizeof(l3), "%s", breach_tx_short_);
        inv2 = true;
    } else if (state_ == UI_TAMPER_ALARM) {
        snprintf(l2, sizeof(l2), "TAMPER DETECTED");
        snprintf(l3, sizeof(l3), "LOCAL SENSOR S:%llu", (unsigned long long)seq);
        inv2 = true;
    } else if (state_ == UI_LOCAL_WARNING) {
        snprintf(l2, sizeof(l2), "STATE: LOCAL_WARNING");
        snprintf(l3, sizeof(l3), "SEQ:%llu", (unsigned long long)seq);
    } else {
        snprintf(l2, sizeof(l2), "STATE: ACTIVE");
        snprintf(l3, sizeof(l3), "SEQ:%llu", (unsigned long long)seq);
    }

    draw_line_if_dirty(0, l0, false);
    draw_line_if_dirty(1, l1, false);
    draw_line_if_dirty(2, l2, inv2);
    draw_line_if_dirty(3, l3, false);
}

void DisplayUI::tick_indicators() {
    tick_phase_ = (tick_phase_ + 1) % 20;
    switch (state_) {
        case UI_NOMINAL:
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_GREEN), 1);
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_RED), 0);
            set_buzzer(false);
            break;
        case UI_LOCAL_WARNING: {
            bool alt = (tick_phase_ % 10) < 5;
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_GREEN), alt ? 1 : 0);
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_RED), alt ? 0 : 1);
            set_buzzer(tick_phase_ < 2);
            break;
        }
        case UI_TAMPER_ALARM:
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_GREEN), 0);
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_RED), 1);
            set_buzzer(true);
            break;
        case UI_CONSENSUS_BREACH: {
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_GREEN), 0);
            gpio_set_level(static_cast<gpio_num_t>(PIN_LED_RED), (tick_phase_ % 2 == 0) ? 1 : 0);
            bool double_beep = (tick_phase_ < 2) || (tick_phase_ >= 4 && tick_phase_ < 6);
            set_buzzer(double_beep);
            break;
        }
    }
}
