#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_system.h"
#include "nvs_flash.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "protocol_examples_common.h"
#include "esp_log.h"

#include "mqtt_client.h"
#include "esp_wifi.h"

/* ================= Macro config ================= */
#define QOS         1                               // QoS cho cả publish và subscribe
#define TOPIC       "khaituan_analysis"             // Topic chung
#define CHUKY       500                            // Chu kỳ publish (ms)
#define BROKER_URI  "mqtt://broker.hivemq.com:1883" // Broker URI

static const char *TAG = "mqtt_dual_qos";
static esp_mqtt_client_handle_t s_client = NULL;

/* ================= Get RSSI helper ================= */
static int get_wifi_rssi(void)
{
    wifi_ap_record_t ap_info;
    if (esp_wifi_sta_get_ap_info(&ap_info) == ESP_OK) {
        return ap_info.rssi;
    }
    return -127; // invalid RSSI
}

/* ================= Global index ================= */
static int msg_index = 0;

/* ================= MQTT publish helper ================= */
static void publish_msg(void)
{
    char payload[128];   // đủ cho ~80–100 bytes payload
    int rssi = get_wifi_rssi();
    msg_index++;

    // 50+ dấu chấm để dễ nhìn MSS / segmentation
    snprintf(payload, sizeof(payload),
             ".................... "
             "RSSI = %d, sequence number = %d "
             "....................",
             rssi, msg_index);

    esp_mqtt_client_publish(
        s_client,
        TOPIC,
        payload,
        0,      // auto strlen
        QOS,
        0
    );
}

static void log_mqtt_sub_app(const char *topic, int topic_len,
                            const char *data, int data_len)
{
    // Timestamp ms từ boot (ổn định để correlate)
    uint32_t ts_ms = esp_log_timestamp();

    printf(
        "\n @@MQTT_SUB@@ ts=%" PRIu32 " topic=%.*s len=%d payload=\"%.*s\"\n",
        ts_ms,
        topic_len,
        topic,
        data_len,
        data_len,
        data
    );
}


/* ================= Publish task ================= */
static void publish_task(void *arg)
{
    while (1) {
        publish_msg();
        vTaskDelay(pdMS_TO_TICKS(CHUKY));
    }
}

/* ================= MQTT event handler ================= */
static void mqtt_event_handler(void *handler_args,
                               esp_event_base_t base,
                               int32_t event_id,
                               void *event_data)
{
    esp_mqtt_event_handle_t event = event_data;
    s_client = event->client;

    switch (event_id) {

    case MQTT_EVENT_CONNECTED:
        ESP_LOGI(TAG, "MQTT connected to broker: %s", BROKER_URI);

        /* Subscribe với QoS macro */
        esp_mqtt_client_subscribe(s_client, TOPIC, QOS);

        /* Start publish task */
        xTaskCreate(
            publish_task,
            "publish_task",
            4096,
            NULL,
            5,
            NULL
        );
        break;

    case MQTT_EVENT_DATA:
        log_mqtt_sub_app(event->topic, event->topic_len,
                         event->data, event->data_len);
        break;
    default:
        break;
    }
}

/* ================= MQTT start ================= */
static void mqtt_app_start(void)
{
    esp_mqtt_client_config_t mqtt_cfg = {
        .broker = {
            .address.uri = BROKER_URI,
        },
        .credentials = {
            .client_id = "esp32-dual-qos-test",
        },
        .session = {
            .disable_clean_session = false,
        }
    };

    s_client = esp_mqtt_client_init(&mqtt_cfg);
    if (!s_client) {
        ESP_LOGE(TAG, "Failed to create MQTT client");
        return;
    }

    esp_mqtt_client_register_event(
        s_client,
        ESP_EVENT_ANY_ID,
        mqtt_event_handler,
        NULL
    );

    esp_mqtt_client_start(s_client);
}

/* ================= app_main ================= */
void app_main(void)
{
    ESP_LOGI(TAG, "Starting MQTT test (QoS=%d, ChuKy=%dms, Topic=%s, Broker=%s)",
             QOS, CHUKY, TOPIC, BROKER_URI);

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());   // WiFi connect

    mqtt_app_start();
}
