#include <Arduino.h>
#include <NimBLEDevice.h>
#include <Preferences.h>
#include <mbedtls/rsa.h>
#include <mbedtls/md.h>
#include <mbedtls/bignum.h>
#include <vector>
#include <string>
#include <cstring>

// Onboard blue LED on ESP32-WROOM-32 DevKitC / DOIT DevKit v1
static constexpr int LED_PIN  = 2;
// Onboard BOOT button (active LOW) — hold 2s to generate a fresh Switch AppID
static constexpr int BOOT_PIN = 0;

// Exact GATT UUIDs decoded from protocol.js
static const char* ADV_SERVICE_UUID     = "b6c3089a-7e4f-487d-b9f8-73a281dd718f";
static const char* GATT_SERVICE_UUID    = "abfaf4c7-5a44-445a-a007-ad19fcb29e99";
static const char* CHR_PROTOCOL_UUID    = "291e0889-cb21-4add-a587-3bb494ca2acf"; // read: 0x01
static const char* CHR_NAME_UUID        = "95c33c9a-9b76-4194-8e41-3b66aa8bb021"; // read: trainer name
static const char* CHR_MODE_UUID        = "8f860fd8-51e4-497d-afed-94253dbe2e0a"; // read: 0x00=pair, 0x01=exchange
static const char* CHR_APP_ID_UUID      = "28fdc6ec-b073-4e4a-bf7e-91af16c3e890"; // write w/ response (69 bytes)
static const char* CHR_INIT_NONCE_UUID  = "2f8b06c2-0e80-45e5-a0dd-ad34c9f7ceb0"; // write w/o response (nonce + \0)
static const char* CHR_COMPLETE_UUID    = "c5b318da-89e6-481f-98e4-b4e0a4203487"; // write w/o response (SaturdayCompleteProto)
static const char* CHR_FINAL_NONCE_UUID = "6324802e-5266-4f4a-95be-3a8f811874fc"; // write w/ response (nonce, no \0)
static const char* CHR_DATA_UUID        = "000dd3aa-d916-4bc7-8a08-ae1a8a008e8a"; // indicate: SaturdayBleSendProto
static const char* CHR_STAGE_UUID       = "e35da264-384e-4db3-ae27-a1ba2b1f533d"; // indicate: SaturdayBleFinalize

// Exact 2048-bit RSA Key Parameters decoded from protocol.js
static const char* RSA_MODULUS_HEX =
    "00cf9edb2ab214b636f3a4ea63f76e82f2067b746563b37b68d01fcb5272c130"
    "7a222ab7d9ac5d8e909bc02061b071059529431574cca75ad3f63997294accf1"
    "c35ed9d79b18f7da90eeff246e3ac806f57f40e4cbe421fded58669591be6a89"
    "48e630474622676c822a0482becf2c93ffbe153ae1a13292ac1713934959c7a6"
    "695d53d7cfaf8b7f001c222f7554a1a93309bca085ff3844fe37d1888e76f6d3"
    "6b7a59f0bd3ce1be79583be1c3a60c7db396941d8d7a8a406d3202810d93e4fc"
    "59ef2bed02e1e27b68228f515f9c2c2c2a538641941279128337404b85d6e356"
    "447a66bbcf53653d21f26761932f011c00e16c570fc82977ff209ad96f65ecf1"
    "d7";

static const char* RSA_PRIVEXP_HEX =
    "495ee224dc79e54ad61f5995aa432b934c2724a30ff0c593ecb8cfa97b543a45"
    "6efd99ab1af69503158777ea0de86308ab644198dd19e74730a4797ee62836e7"
    "cc053fe457967f6ee886d1e10274ddc0b40fc2cb2afbb838c01cc08e98b41d7f"
    "dd9902170ee16dbf320a160a483c80b0c803c8a323cc33790d4ea5a62e4c17ca"
    "5163fa01d63d653429c309c6452c00f0e19fd8afa76d316f899790a53d9e2989"
    "1ac5e992249475443526271a11ea5a68f803190a896d4efc5fa33dcad3e1f615"
    "5e2531654757f737e15814d16f396eb25833c518fbeb53fcc39394510a79b07a"
    "384fc26a0ef4f3524ba6062aebc06fa26bbe6fcaa1435304904498ed5c9a42c1";

static const char* RSA_PUBEXP_HEX = "010001"; // 65537

static Preferences prefs;
static std::vector<uint8_t> appId69(69, 0);
static std::string currentNonce;

enum class ExchangeStep {
  IDLE,
  WAIT_DATA,
  GOT_DATA,
  WAIT_FINALIZE,
  GOT_FINALIZE
};

static volatile ExchangeStep stepState = ExchangeStep::IDLE;
static int64_t rxTransactionId = 0;
static std::string rxAppId;
static std::string rxNonce;

// --- Minimal Protobuf Helpers (Varint + Length-Delimited) ---

static void pbWriteVarint(std::vector<uint8_t>& out, uint64_t val) {
  while (val >= 0x80) {
    out.push_back(static_cast<uint8_t>((val & 0x7F) | 0x80));
    val >>= 7;
  }
  out.push_back(static_cast<uint8_t>(val));
}

static void pbWriteTag(std::vector<uint8_t>& out, uint32_t fieldNum, uint8_t wireType) {
  pbWriteVarint(out, (static_cast<uint64_t>(fieldNum) << 3) | wireType);
}

static void pbWriteBytes(std::vector<uint8_t>& out, uint32_t fieldNum, const uint8_t* data, size_t len) {
  pbWriteTag(out, fieldNum, 2);
  pbWriteVarint(out, len);
  out.insert(out.end(), data, data + len);
}

static bool pbReadVarint(const uint8_t* buf, size_t len, size_t& pos, uint64_t& val) {
  val = 0;
  int shift = 0;
  while (pos < len && shift <= 63) {
    uint8_t b = buf[pos++];
    val |= static_cast<uint64_t>(b & 0x7F) << shift;
    if ((b & 0x80) == 0) return true;
    shift += 7;
  }
  return false;
}

struct PbField {
  uint32_t fieldNum;
  uint8_t wireType;
  uint64_t varintVal;
  const uint8_t* bytesPtr;
  size_t bytesLen;
};

static std::vector<PbField> pbDecode(const uint8_t* buf, size_t len) {
  std::vector<PbField> fields;
  size_t pos = 0;
  while (pos < len) {
    uint64_t tag = 0;
    if (!pbReadVarint(buf, len, pos, tag)) break;
    PbField f{};
    f.fieldNum = static_cast<uint32_t>(tag >> 3);
    f.wireType = static_cast<uint8_t>(tag & 0x07);
    if (f.wireType == 0) {
      if (!pbReadVarint(buf, len, pos, f.varintVal)) break;
      fields.push_back(f);
    } else if (f.wireType == 2) {
      uint64_t slen = 0;
      if (!pbReadVarint(buf, len, pos, slen) || pos + slen > len) break;
      f.bytesPtr = buf + pos;
      f.bytesLen = static_cast<size_t>(slen);
      pos += f.bytesLen;
      fields.push_back(f);
    } else {
      break;
    }
  }
  return fields;
}

// --- Crypto & Nonce Helpers ---

static uint64_t fnv1a64(const uint8_t* data, size_t len) {
  uint64_t hash = 0xcbf29ce484222645ULL;
  for (size_t i = 0; i < len; ++i) {
    hash ^= data[i];
    hash *= 0x100000001b3ULL;
  }
  return hash;
}

static std::string generateNonce() {
  uint64_t seed = static_cast<uint64_t>(esp_timer_get_time()) ^
                  (static_cast<uint64_t>(esp_random()) << 32);
  uint64_t h = fnv1a64(reinterpret_cast<const uint8_t*>(&seed), sizeof(seed));
  char buf[20];
  snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(h));
  return std::string(buf);
}

static bool rsaSignPkcs1Sha256(const uint8_t* msg, size_t msgLen, uint8_t sigOut[256]) {
  uint8_t hash[32];
  if (mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), msg, msgLen, hash) != 0) {
    return false;
  }

  mbedtls_rsa_context rsa;
  mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);

  bool ok = false;
  if (mbedtls_mpi_read_string(&rsa.N, 16, RSA_MODULUS_HEX) == 0 &&
      mbedtls_mpi_read_string(&rsa.E, 16, RSA_PUBEXP_HEX) == 0 &&
      mbedtls_mpi_read_string(&rsa.D, 16, RSA_PRIVEXP_HEX) == 0) {
    rsa.len = (mbedtls_mpi_bitlen(&rsa.N) + 7) >> 3;
    if (rsa.len == 256 &&
        mbedtls_rsa_pkcs1_sign(&rsa, nullptr, nullptr, MBEDTLS_RSA_PRIVATE,
                               MBEDTLS_MD_SHA256, 32, hash, sigOut) == 0) {
      ok = true;
    }
  }

  mbedtls_rsa_free(&rsa);
  return ok;
}

static void generateNewAppId() {
  uint8_t r[16];
  for (int i = 0; i < 16; i += 4) {
    uint32_t rnd = esp_random();
    memcpy(&r[i], &rnd, 4);
  }
  r[6] = (r[6] & 0x0F) | 0x40;
  r[8] = (r[8] & 0x3F) | 0x80;

  char idStr[48];
  snprintf(idStr, sizeof(idStr),
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x+titan",
           r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
           r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);

  std::fill(appId69.begin(), appId69.end(), 0);
  memcpy(appId69.data(), idStr, strlen(idStr));
  prefs.putBytes("app_id", appId69.data(), 69);
}

static void initPersistentAppId() {
  prefs.begin("pogo_switch", false);
  if (prefs.getBytesLength("app_id") == 69) {
    prefs.getBytes("app_id", appId69.data(), 69);
    return;
  }
  generateNewAppId();
}

// --- BLE Indication Handler (Android uses DATA, iOS uses STAGE) ---

static void handleIndication(NimBLERemoteCharacteristic* pChr, uint8_t* pData, size_t length, bool isNotify) {
  auto outer = pbDecode(pData, length);
  const uint8_t* innerPtr = nullptr;
  size_t innerLen = 0;
  for (const auto& f : outer) {
    if (f.fieldNum == 1 && f.wireType == 2) {
      innerPtr = f.bytesPtr;
      innerLen = f.bytesLen;
      break;
    }
  }
  if (!innerPtr) return;

  auto inner = pbDecode(innerPtr, innerLen);

  if (stepState == ExchangeStep::WAIT_DATA) {
    for (const auto& f : inner) {
      if (f.fieldNum == 2 && f.wireType == 0) rxTransactionId = static_cast<int64_t>(f.varintVal);
      if (f.fieldNum == 3 && f.wireType == 2) rxAppId.assign(reinterpret_cast<const char*>(f.bytesPtr), f.bytesLen);
      if (f.fieldNum == 4 && f.wireType == 2) rxNonce.assign(reinterpret_cast<const char*>(f.bytesPtr), f.bytesLen);
    }
    stepState = ExchangeStep::GOT_DATA;
  } else if (stepState == ExchangeStep::WAIT_FINALIZE) {
    stepState = ExchangeStep::GOT_FINALIZE;
  }
}

static void blinkLed(int count, int onMs, int offMs) {
  for (int i = 0; i < count; ++i) {
    digitalWrite(LED_PIN, LOW);
    delay(offMs);
    digitalWrite(LED_PIN, HIGH);
    delay(onMs);
  }
}

void setup() {
  pinMode(LED_PIN, OUTPUT);
  pinMode(BOOT_PIN, INPUT_PULLUP);
  digitalWrite(LED_PIN, LOW); // Off while booting

  Serial.begin(115200);
  initPersistentAppId();

  NimBLEDevice::init("Nintendo Switch");
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);

  // Solid ON = Booted and ready to pair / receive postcards
  digitalWrite(LED_PIN, HIGH);
  Serial.printf("[READY] Switch AppID: %s\n", reinterpret_cast<const char*>(appId69.data()));
}

void loop() {
  // Optional: Hold BOOT button for 2 seconds to rotate Switch UUID
  if (digitalRead(BOOT_PIN) == LOW) {
    uint32_t heldStart = millis();
    while (digitalRead(BOOT_PIN) == LOW && millis() - heldStart < 2000) {
      delay(10);
    }
    if (millis() - heldStart >= 2000) {
      generateNewAppId();
      Serial.printf("[RESET] New Switch AppID: %s\n", reinterpret_cast<const char*>(appId69.data()));
      blinkLed(5, 80, 80);
    }
  }

  NimBLEScan* pScan = NimBLEDevice::getScan();
  pScan->setActiveScan(true);
  pScan->setInterval(45);
  pScan->setWindow(20);

  NimBLEScanResults results = pScan->start(2, false);
  NimBLEClient* pClient = nullptr;

  for (int i = 0; i < results.getCount(); ++i) {
    NimBLEAdvertisedDevice dev = results.getDevice(i);
    if (dev.isAdvertisingService(NimBLEUUID(ADV_SERVICE_UUID))) {
      pClient = NimBLEDevice::createClient();
      if (pClient->connect(&dev)) break;
      NimBLEDevice::deleteClient(pClient);
      pClient = nullptr;
    }
  }

  if (!pClient) {
    delay(200);
    return;
  }

  NimBLERemoteService* pSvc = pClient->getService(GATT_SERVICE_UUID);
  if (pSvc) {
    auto* cProto      = pSvc->getCharacteristic(CHR_PROTOCOL_UUID);
    auto* cName       = pSvc->getCharacteristic(CHR_NAME_UUID);
    auto* cMode       = pSvc->getCharacteristic(CHR_MODE_UUID);
    auto* cAppId      = pSvc->getCharacteristic(CHR_APP_ID_UUID);
    auto* cInitNonce  = pSvc->getCharacteristic(CHR_INIT_NONCE_UUID);
    auto* cComplete   = pSvc->getCharacteristic(CHR_COMPLETE_UUID);
    auto* cFinalNonce = pSvc->getCharacteristic(CHR_FINAL_NONCE_UUID);
    auto* cData       = pSvc->getCharacteristic(CHR_DATA_UUID);
    auto* cStage      = pSvc->getCharacteristic(CHR_STAGE_UUID);

    if (cProto && cMode && cAppId) {
      std::string proto = cProto->readValue();
      std::string trainer = cName ? cName->readValue() : "";
      std::string modeStr = cMode->readValue();
      uint8_t mode = modeStr.empty() ? 0xFF : static_cast<uint8_t>(modeStr[0]);

      Serial.printf("[BLE] Trainer='%s' Proto=0x%02x Mode=0x%02x\n",
                    trainer.c_str(), proto.empty() ? 0 : static_cast<uint8_t>(proto[0]), mode);

      if (!proto.empty() && static_cast<uint8_t>(proto[0]) == 0x01) {
        if (mode == 0x00) {
          // Connection 1: Pair
          cAppId->writeValue(appId69.data(), appId69.size(), true);
          Serial.println("[PAIR] Paired with Pokémon GO");
          blinkLed(3, 150, 150);
        } else if (mode == 0x01 && cInitNonce && cComplete && cFinalNonce && cData && cStage) {
          // Connection 2: Postcard Exchange
          currentNonce = generateNonce();
          rxTransactionId = 0;
          rxAppId.clear();
          rxNonce.clear();
          stepState = ExchangeStep::WAIT_DATA;

          if (cData->canIndicate()) cData->subscribe(false, handleIndication, true);
          if (cStage->canIndicate()) cStage->subscribe(false, handleIndication, true);

          cAppId->writeValue(appId69.data(), appId69.size(), true);

          std::vector<uint8_t> initNonceBytes(currentNonce.begin(), currentNonce.end());
          initNonceBytes.push_back('\0');
          cInitNonce->writeValue(initNonceBytes.data(), initNonceBytes.size(), false);

          uint32_t t0 = millis();
          while (pClient->isConnected() && stepState == ExchangeStep::WAIT_DATA && millis() - t0 < 4000) {
            delay(5);
          }

          if (stepState == ExchangeStep::GOT_DATA &&
              rxNonce == currentNonce &&
              rxAppId == reinterpret_cast<const char*>(appId69.data())) {
            std::vector<uint8_t> reqProto;
            pbWriteTag(reqProto, 1, 0);
            pbWriteVarint(reqProto, static_cast<uint64_t>(rxTransactionId));
            pbWriteBytes(reqProto, 2, reinterpret_cast<const uint8_t*>(currentNonce.data()), currentNonce.size());

            uint8_t sig[256];
            if (rsaSignPkcs1Sha256(reqProto.data(), reqProto.size(), sig)) {
              std::vector<uint8_t> completeProto;
              pbWriteBytes(completeProto, 1, reqProto.data(), reqProto.size());
              pbWriteBytes(completeProto, 2, sig, 256);
              pbWriteBytes(completeProto, 3, sig, 16);

              stepState = ExchangeStep::WAIT_FINALIZE;
              cComplete->writeValue(completeProto.data(), completeProto.size(), false);

              t0 = millis();
              while (pClient->isConnected() && stepState == ExchangeStep::WAIT_FINALIZE && millis() - t0 < 4000) {
                delay(5);
              }

              if (stepState == ExchangeStep::GOT_FINALIZE) {
                cFinalNonce->writeValue(reinterpret_cast<const uint8_t*>(currentNonce.data()),
                                        currentNonce.size(), true);
                Serial.println("[EXCHANGE] Success! Coin Bag unlocked.");
                blinkLed(6, 70, 70);
              }
            }
          }
        }
      }
    }
  }

  pClient->disconnect();
  NimBLEDevice::deleteClient(pClient);
  digitalWrite(LED_PIN, HIGH);
  delay(1000);
}
