#include <stdio.h>
#include <stdint.h>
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

static const char *TAG = "mqtt_dual_qos";

static esp_mqtt_client_handle_t s_client = NULL;

/* ================= MQTT publish helper ================= */
static void publish_msg(int qos)
{
    char payload[32];
    snprintf(payload, sizeof(payload), "this is qos %d", qos);

    char topic[32];
    snprintf(topic, sizeof(topic), "/topic/qos%d", qos);

    esp_mqtt_client_publish(
        s_client,
        topic,
        payload,
        0,      // auto strlen
        qos,
        0
    );
}

/* ================= Publish task ================= */
static void publish_all_qos_task(void *arg)
{
    while (1) {
        //publish_msg(0);
        // publish_msg(1);
        publish_msg(2);

        vTaskDelay(pdMS_TO_TICKS(3000));   // 3 seconds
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
        ESP_LOGI(TAG, "MQTT connected (plain TCP)");
        xTaskCreate(
            publish_all_qos_task,
            "publish_all_qos_task",
            4096,
            NULL,
            5,
            NULL
        );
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
            .address.uri = "mqtt://broker.hivemq.com:1883",
        },
        .credentials = {
            .client_id = "esp32-dual-qos-test",
        },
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
    ESP_LOGI(TAG, "Starting MQTT dual QoS test");

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());

    mqtt_app_start();
}
