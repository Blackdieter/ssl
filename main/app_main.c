#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include "esp_system.h"
#include "nvs_flash.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "protocol_examples_common.h"

#include "esp_log.h"
#include "mqtt_client.h"
#include "esp_tls.h"
#include "esp_sntp.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_http_server.h"
#include <sys/time.h>
static const char *TAG = "mqtts_example";
static esp_mqtt_client_handle_t s_client = NULL;
static uint32_t seq_counter = 0;

// ===== Configurable parameters =====
static int g_frequency_ms = 1000;   // default 1 msg/s
static int g_payload_size = 200;    // default 200 bytes
static int g_qos = 0;               // default QoS 0

#if CONFIG_BROKER_CERTIFICATE_OVERRIDDEN == 1
static const uint8_t mqtt_eclipseprojects_io_pem_start[]  = "-----BEGIN CERTIFICATE-----\n" CONFIG_BROKER_CERTIFICATE_OVERRIDE "\n-----END CERTIFICATE-----";
#else
extern const uint8_t mqtt_eclipseprojects_io_pem_start[]   asm("_binary_mqtt_eclipseprojects_io_pem_start");
#endif
extern const uint8_t mqtt_eclipseprojects_io_pem_end[]   asm("_binary_mqtt_eclipseprojects_io_pem_end");

// ===== SNTP init =====
static void initialize_sntp(void)
{
    ESP_LOGI(TAG, "Initializing SNTP");
    sntp_setoperatingmode(SNTP_OPMODE_POLL);
    sntp_setservername(0, "pool.ntp.org");
    sntp_init();
}

// ===== Config setter =====
void set_publish_config(int qos, int payload_size, int frequency_ms)
{
    if (payload_size < 30) payload_size = 30; // enforce minimum
    g_qos = qos;
    g_payload_size = payload_size;
    g_frequency_ms = frequency_ms;
    ESP_LOGI(TAG, "Config set: qos=%d, payload_size=%d, freq=%dms",
             g_qos, g_payload_size, g_frequency_ms);
}

// ===== Publish NTP time task =====
static void publish_time_task(void *arg)
{
    while (1) {
        // Epoch time in ms

        struct timeval tv;
        gettimeofday(&tv, NULL);
        uint64_t pub_ts_epoch_ms = (uint64_t)tv.tv_sec * 1000ULL + (tv.tv_usec / 1000ULL);


        // Local send timestamp in ms
        double local_send_ts = (double)esp_timer_get_time() / 1000.0;

        // RSSI
        wifi_ap_record_t ap_info;
        int rssi = 0;
        if (esp_wifi_sta_get_ap_info(&ap_info) == ESP_OK) {
            rssi = ap_info.rssi;
        }

        // Build CSV payload with all fields
        char payload[512];
        int written = snprintf(payload, sizeof(payload),
                 "%" PRIu32 ",%" PRIu64 ",%.3f,%d,%d,%d,",
                 seq_counter,
                 pub_ts_epoch_ms,
                 local_send_ts,
                 g_qos,
                 0, // packet_id placeholder
                 g_payload_size);

        // Simple checksum
        uint32_t checksum = 0;
        for (int i = 0; i < written; i++) checksum += payload[i];

        // Append checksum and RSSI
        int written2 = snprintf(payload + written, sizeof(payload) - written,
                                "%" PRIu32 ",%d", checksum, rssi);
        written += written2;

        // Pad to desired payload size
        if (written < g_payload_size) {
            memset(payload + written, 'X', g_payload_size - written);
            payload[g_payload_size] = '\0';
        }

        // Publish
        int packet_id = esp_mqtt_client_publish(s_client, "/topic/ntp_time",
                                                payload, g_payload_size, g_qos, 0);

        ESP_LOGI(TAG, "Log: seq=%" PRIu32 ", ts=%" PRIu64 ", qos=%d, packet_id=%d, size=%d, checksum=%" PRIu32 ", rssi=%d",
                 seq_counter, pub_ts_epoch_ms, g_qos, packet_id, g_payload_size, checksum, rssi);

        seq_counter++;
        vTaskDelay(pdMS_TO_TICKS(g_frequency_ms));
    }
}

// ===== HTTP handler for config =====
static esp_err_t config_handler(httpd_req_t *req)
{
    char buf[100];
    if (httpd_req_get_url_query_str(req, buf, sizeof(buf)) == ESP_OK) {
        ESP_LOGI(TAG, "Query: %s", buf);
        int freq = g_frequency_ms;
        int size = g_payload_size;
        int qos  = g_qos;
        char param[16];

        if (httpd_query_key_value(buf, "F", param, sizeof(param)) == ESP_OK) {
            freq = atoi(param);
        }
        if (httpd_query_key_value(buf, "P", param, sizeof(param)) == ESP_OK) {
            size = atoi(param);
        }
        if (httpd_query_key_value(buf, "Q", param, sizeof(param)) == ESP_OK) {
            qos = atoi(param);
        }

        set_publish_config(qos, size, freq);
    }

    const char* resp_str = "Config updated!";
    httpd_resp_send(req, resp_str, strlen(resp_str));
    return ESP_OK;
}

// ===== Start web server =====
static httpd_handle_t start_webserver(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    httpd_handle_t server = NULL;

    if (httpd_start(&server, &config) == ESP_OK) {
        httpd_uri_t config_uri = {
            .uri       = "/config",
            .method    = HTTP_GET,
            .handler   = config_handler,
            .user_ctx  = NULL
        };
        httpd_register_uri_handler(server, &config_uri);
    }
    return server;
}

// ===== MQTT event handler =====
static void mqtt_event_handler(void *handler_args, esp_event_base_t base,
                               int32_t event_id, void *event_data)
{
    esp_mqtt_event_handle_t event = event_data;
    s_client = event->client;

    switch ((esp_mqtt_event_id_t)event_id) {
    case MQTT_EVENT_CONNECTED:
        ESP_LOGI(TAG, "MQTT_EVENT_CONNECTED");
        xTaskCreate(publish_time_task, "publish_time_task", 4096, NULL, 5, NULL);
        break;
    case MQTT_EVENT_DISCONNECTED:
        ESP_LOGI(TAG, "MQTT_EVENT_DISCONNECTED");
        break;
    default:
        break;
    }
}

// ===== MQTT start =====
static void mqtt_app_start(void)
{
    const esp_mqtt_client_config_t mqtt_cfg = {
        .broker = {
            .address.uri = CONFIG_BROKER_URI,
            .verification.certificate = (const char *)mqtt_eclipseprojects_io_pem_start
        },
        .credentials = {
            .username = "admin",
            .authentication.password = "Toilaadmin1",
            .client_id = "esp32-client-01-idf"
        },
    };

    s_client = esp_mqtt_client_init(&mqtt_cfg);
    esp_mqtt_client_register_event(s_client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL);
    esp_mqtt_client_start(s_client);
}

void app_main(void)
{
    ESP_LOGI(TAG, "[APP] Startup..");

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());

    initialize_sntp();

    // Default config
    set_publish_config(0, 200, 1000);

    // Start web server
    start_webserver();

    // Start MQTT
    mqtt_app_start();
}
