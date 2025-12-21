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

static const char *TAG = "mqtt_dual_qos";

static esp_mqtt_client_handle_t s_client = NULL;
static uint32_t seq_qos0 = 0;
static uint32_t seq_qos1 = 0;
static uint32_t seq_qos2 = 0;

// ===== Configurable parameters =====
static int g_frequency_ms = 2000;
static int g_payload_size = 200;

// MQTT certificate
#if CONFIG_BROKER_CERTIFICATE_OVERRIDDEN == 1
static const uint8_t mqtt_eclipseprojects_io_pem_start[]  =
"-----BEGIN CERTIFICATE-----\n"
CONFIG_BROKER_CERTIFICATE_OVERRIDE
"\n-----END CERTIFICATE-----";
#else
extern const uint8_t mqtt_eclipseprojects_io_pem_start[] asm("_binary_mqtt_eclipseprojects_io_pem_start");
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

// ===== Apply config =====
void set_publish_config(int payload_size, int frequency_ms)
{
    if (payload_size < 30) payload_size = 30;
    g_payload_size = payload_size;
    g_frequency_ms = frequency_ms;

    ESP_LOGI(TAG, "Config set: payload_size=%d, freq=%dms",
             g_payload_size, g_frequency_ms);
}

// ===== Helper function to build and publish message =====
static void publish_msg(int qos, uint32_t seq_counter, const char *topic_base)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t pub_ts_epoch_ms =
        (uint64_t)tv.tv_sec * 1000ULL + (tv.tv_usec / 1000ULL);

    double local_send_ts = (double)esp_timer_get_time() / 1000.0;

    wifi_ap_record_t ap_info;
    int rssi = 0;
    if (esp_wifi_sta_get_ap_info(&ap_info) == ESP_OK) {
        rssi = ap_info.rssi;
    }

    char payload[512];
    int written = snprintf(payload, sizeof(payload),
                           "%" PRIu32 ",%" PRIu64 ",%.3f,%d,0,%d,",
                           seq_counter,
                           pub_ts_epoch_ms,
                           local_send_ts,
                           qos,
                           g_payload_size);

    uint32_t checksum = 0;
    for (int i = 0; i < written; i++) checksum += payload[i];

    int written2 = snprintf(payload + written, sizeof(payload) - written,
                            "%" PRIu32 ",%d", checksum, rssi);

    written += written2;

    if (written < g_payload_size) {
        memset(payload + written, 'X', g_payload_size - written);
        payload[g_payload_size] = '\0';
    }

    char topic[64];
    snprintf(topic, sizeof(topic), "/topic/%s", topic_base);

    int packet_id = esp_mqtt_client_publish(
        s_client, topic,
        payload, g_payload_size,
        qos, 0);

    ESP_LOGI(TAG,
             "SEQ=%" PRIu32 ", qos=%d, packet_id=%d, size=%d, checksum=%" PRIu32 ", rssi=%d",
             seq_counter, qos, packet_id, g_payload_size, checksum, rssi);
}

static int compute_dynamic_frequency(uint32_t seq)
{
    if (seq < 50) {
        return 0;   // first 50 messages: warm-up phase → send as fast as possible
    }

    int seq_after_50 = seq - 50;

    // drop every 200 seq
    int step = seq_after_50 / 200;

    int freq = 2000 - step * 200;

    if (freq < 600)
        freq = 600;

    return freq;
}

static void publish_qos0_task(void *arg)
{
    while (1) {
        int dyn_freq = compute_dynamic_frequency(seq_qos0);

        publish_msg(0, seq_qos0++, "qos0");

        if (dyn_freq > 0)
            vTaskDelay(pdMS_TO_TICKS(dyn_freq));
        else
            taskYIELD();  // send continuously during warm-up
    }
}

static void publish_qos1_task(void *arg)
{
    while (1) {
        int dyn_freq = compute_dynamic_frequency(seq_qos1);

        publish_msg(1, seq_qos1++, "qos1");

        if (dyn_freq > 0)
            vTaskDelay(pdMS_TO_TICKS(dyn_freq));
        else
            taskYIELD();
    }
}

static void publish_qos2_task(void *arg)
{
    while (1) {
        int dyn_freq = compute_dynamic_frequency(seq_qos2);

        publish_msg(2, seq_qos2++, "qos2");

        if (dyn_freq > 0)
            vTaskDelay(pdMS_TO_TICKS(dyn_freq));
        else
            taskYIELD();
    }
}


// ===== HTTP handler =====
static esp_err_t config_handler(httpd_req_t *req)
{
    char buf[100];
    if (httpd_req_get_url_query_str(req, buf, sizeof(buf)) == ESP_OK) {

        int freq = g_frequency_ms;
        int size = g_payload_size;
        char param[16];

        if (httpd_query_key_value(buf, "F", param, sizeof(param)) == ESP_OK)
            freq = atoi(param);

        if (httpd_query_key_value(buf, "P", param, sizeof(param)) == ESP_OK)
            size = atoi(param);

        set_publish_config(size, freq);
    }

    httpd_resp_send(req, "Config updated!", strlen("Config updated!"));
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

    if (event_id == MQTT_EVENT_CONNECTED) {
        ESP_LOGI(TAG, "MQTT connected");

        xTaskCreate(publish_qos0_task, "publish_qos0_task", 4096, NULL, 5, NULL);
        xTaskCreate(publish_qos1_task, "publish_qos1_task", 4096, NULL, 5, NULL);
        xTaskCreate(publish_qos2_task, "publish_qos2_task", 4096, NULL, 5, NULL);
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
            .client_id = "esp32-dualqos"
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

    set_publish_config(200, 1000);

    start_webserver();
    mqtt_app_start();
}
