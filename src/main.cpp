#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <AESLib.h>
#include <ArduinoJson.h>
#include <SHA256.h>

const char* SSID       = "EACCESS-M5";
const char* PASSWORD   = "hostelnet";
const char* SERVER_URL = "http://172.17.13.44:5000/data";

byte AES_KEY[] = "MySecretKey12345";
byte AES_IV[]  = "InitVector123456";

AESLib aesLib;


String sha256Hash(String data) {
    SHA256 hasher;
    hasher.update((const uint8_t*)data.c_str(), data.length());
    byte hash[32];
    hasher.finalize(hash, 32);
    String hex = "";
    for (int i = 0; i < 32; i++) {
        if (hash[i] < 0x10) hex += "0";
        hex += String(hash[i], HEX);
    }
    return hex;
}


String base64_encode_bytes(byte* data, int len) {
    const char* b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    String output = "";
    for (int i = 0; i < len; i += 3) {
        byte b0 = data[i];
        byte b1 = (i+1 < len) ? data[i+1] : 0;
        byte b2 = (i+2 < len) ? data[i+2] : 0;
        output += b64chars[b0 >> 2];
        output += b64chars[((b0 & 0x03) << 4) | (b1 >> 4)];
        output += (i+1 < len) ? b64chars[((b1 & 0x0F) << 2) | (b2 >> 6)] : '=';
        output += (i+2 < len) ? b64chars[b2 & 0x3F] : '=';
    }
    return output;
}


String base64_decode_str(String input) {
    const char* b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int in_len  = input.length();
    int out_len = in_len / 4 * 3;
    if (input[in_len - 1] == '=') out_len--;
    if (input[in_len - 2] == '=') out_len--;
    String output = "";
    for (int i = 0; i < in_len; i += 4) {
        uint32_t a = input[i]   == '=' ? 0 : strchr(b64chars, input[i])   - b64chars;
        uint32_t b = input[i+1] == '=' ? 0 : strchr(b64chars, input[i+1]) - b64chars;
        uint32_t c = input[i+2] == '=' ? 0 : strchr(b64chars, input[i+2]) - b64chars;
        uint32_t d = input[i+3] == '=' ? 0 : strchr(b64chars, input[i+3]) - b64chars;
        uint32_t triple = (a << 18) + (b << 12) + (c << 6) + d;
        if (i/4*3     < out_len) output += (char)((triple >> 16) & 0xFF);
        if (i/4*3 + 1 < out_len) output += (char)((triple >>  8) & 0xFF);
        if (i/4*3 + 2 < out_len) output += (char)((triple >>  0) & 0xFF);
    }
    return output;
}


String encryptMsg(String plaintext) {
    int len        = plaintext.length();
    int pad_val    = 16 - (len % 16);
    int padded_len = len + pad_val;
    byte plain[padded_len];
    byte cipher[padded_len];
    for (int i = 0; i < len; i++)          plain[i] = plaintext[i];
    for (int i = len; i < padded_len; i++) plain[i] = pad_val;
    byte iv_copy[16];
    memcpy(iv_copy, AES_IV, 16);
    aesLib.encrypt(plain, padded_len, cipher, AES_KEY, 128, iv_copy);
    return base64_encode_bytes(cipher, padded_len);
}


String decryptMsg(String enc_b64) {
    String decoded_str = base64_decode_str(enc_b64);
    int    dec_len     = decoded_str.length();
    byte decoded[dec_len];
    for (int i = 0; i < dec_len; i++) decoded[i] = (byte)decoded_str[i];
    byte plain[dec_len];
    byte iv_copy[16];
    memcpy(iv_copy, AES_IV, 16);
    aesLib.decrypt(decoded, dec_len, plain, AES_KEY, 128, iv_copy);
    int pad_val = plain[dec_len - 1];
    plain[dec_len - pad_val] = '\0';
    return String((char*)plain);
}


void connectWifi() {
    Serial.print("Connecting to WiFi");
    WiFi.begin(SSID, PASSWORD);
    while (WiFi.status() != WL_CONNECTED) {
        delay(500);
        Serial.print(".");
    }
    Serial.println(" connected");
}


void sendPayment(String mac, float amount) {

    if (WiFi.status() != WL_CONNECTED) connectWifi();

    // Build inner payload
    StaticJsonDocument<128> doc;
    doc["mac"]    = mac;
    doc["amount"] = amount;
    doc["ts"]     = millis() / 1000UL;
    String payload;
    serializeJson(doc, payload);

    // Hash + encrypt
    String hash      = sha256Hash(payload);
    unsigned long t0 = millis();
    String encrypted = encryptMsg(payload);
    unsigned long enc_ms = millis() - t0;

    // Outer wrapper
    StaticJsonDocument<512> outer;
    outer["msg"]    = encrypted;
    outer["hash"]   = hash;
    outer["enc_ms"] = enc_ms;
    outer["heap_b"] = ESP.getFreeHeap();
    String body;
    serializeJson(outer, body);

    // POST
    WiFiClient client;
    HTTPClient http;
    http.begin(client, SERVER_URL);
    http.addHeader("Content-Type", "application/json");
    int status = http.POST(body);

    if (status == 200) {
        StaticJsonDocument<256> resp;
        deserializeJson(resp, http.getString());
        String reply = decryptMsg(resp["msg"].as<String>());
        Serial.println("Server: " + reply);
    } else {
        Serial.println("POST failed: " + String(status));
    }

    http.end();
}


void setup() {
    Serial.begin(115200);
    connectWifi();
    sendPayment("A4:CF:12:7E:3B:09", 249.75);
}


void loop() {
    delay(10000);
    sendPayment("A4:CF:12:7E:3B:09", 249.75);
}