import paho.mqtt.client as mqtt
import time

BROKER = "broker.hivemq.com"
PORT   = 1883
TOPIC  = "khaihust/test/"

# Create client with old callback API
client = mqtt.Client(
    client_id="python-publisher",
    protocol=mqtt.MQTTv311,
    transport="tcp",
    callback_api_version=mqtt.CallbackAPIVersion.VERSION1
)

client.connect(BROKER, PORT, keepalive=60)

for i in range(5):
    message = f"Hello MQTT {i}"
    client.publish(TOPIC, message, qos=0)
    print("Sent:", message)
    time.sleep(1)

client.disconnect()
