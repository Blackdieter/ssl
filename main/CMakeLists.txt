idf_component_register(SRCS "app_main.c"
                    PRIV_REQUIRES mqtt esp_partition nvs_flash esp_netif esp_wifi esp_http_server app_update
                    INCLUDE_DIRS ".")
