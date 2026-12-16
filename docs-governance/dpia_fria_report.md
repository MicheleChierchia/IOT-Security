# DPIA e FRIA Report - IOT-Security Cold-Chain v2.6

## 1. Ambito e Finalita' del Trattamento
Il sistema IOT-Security monitora la catena del freddo farmaceutica mediante un cluster distribuito a 4 nodi (1 nodo fisico ESP32 `node-0` e 3 validatori virtuali `node-1..3`), consenso PBFT con Hybrid Quorum, simulatore TEE e notarizzazione su blockchain Ethereum locale (`ColdChainAudit.sol`).

## 2. Conformita' GDPR e DPIA (Data Protection Impact Assessment - Art. 35 GDPR)

### 2.1 Minimizzazione dei Dati (Art. 5(1)(c) GDPR)
- Nessun dato personale diretto (nominativi autisti, targhe, dati pazienti, coordinate GPS continue) transita sul bus MQTTS o viene scritto on-chain.
- I payload di telemetria contengono esclusivamente grandezze fisiche (`temp_dht_x100`, `temp_therm_x100`, `delta_temp_x100`, `g_mag_mg`), identificativi tecnici di dispositivo (`device_id`, `node_id`) e identificativo di lotto (`batch_id`).
- Il tracciamento lavorativo indiretto degli operatori logistici e' prevenuto evitando coordinate GPS continue a favore di soli controlli di conformita' ambientale per macro-tratta.

### 2.2 Pseudonimizzazione e Salted Cryptographic Commitment (Art. 4(5) e Art. 17 GDPR)
- I log tecnici associati a `batch_id` e `timestamp` possono costituire dati indirettamente identificabili se correlati con sistemi ERP clinici esterni.
- Gli ERP aziendali e le anagrafiche restano fisicamente e logicamente separati dal layer IoT/blockchain.
- Su Ethereum viene registrato esclusivamente il commitment crittografico `telemetryHash = SHA256(canonical_payload_bytes || salt)` con `salt` a 256 bit generato via CSPRNG (`os.urandom(32)`).
- **Crypto-Shredding (Art. 17 GDPR - Diritto alla Cancellazione):** l'invocazione della procedura di cancellazione su `tee-oracle/offchain_storage.py` (`crypto_shred_incident`) elimina irreversibilmente sia `salt_hex` sia `canonical_payload_json` dal database SQLite off-chain (`audit_store.db`), conservando unicamente i metadati tecnici anonimi e rendendo l'hash on-chain matematicamente irreversibile.

## 3. FRIA (Fundamental Rights Impact Assessment)

### 3.1 Rischio sui Diritti Fondamentali (Tutela della Salute)
- Un falso allarme automatico non mitigato potrebbe causare lo scarto ingiustificato di farmaci salvavita o vaccini mRNA, con impatto diretto sulla disponibilita' terapeutica.
- Al contrario, un mancato allarme (es. spoofing locale su sensore singolo) potrebbe consentire la somministrazione di farmaci degradati.

### 3.2 Misure Tecniche e Organizzative di Mitigazione
1. **Sensor Fusion Differenziale e Anti-Tampering Locale:** confronto continuo DHT11 vs NTC (finestra 10 s, baseline congelata pre-anomalia, fallback `DeltaT > 6.0 C` su 8 cicli, rilevamento disconnessione sensori) per isolare spoofing locali senza inquinare il consenso ambientale.
2. **Consenso Bizantino PBFT (`N = 4, f = 1, quorum >= 3`):** nessuna singola anomalia o nodo compromesso puo' generare un commit on-chain.
3. **Valutazione Continua del Rischio (Fuzzy Risk Engine Mamdani):** la dashboard locale espone `RiskIndex` `[0, 100]` con principio fail-safe su 27 regole complete, mappando esplicitamente `LOCAL_WARNING` e `SUSPECTED` su Affidabilita' Media e `DEAD` / `sensor_tamper` / errori di firma su Affidabilita' Bassa.
4. **Human-in-the-Loop Obbligatorio (`resolveOrAuditBatch`):** un lotto marcato `COMPROMISED` dallo smart contract non puo' essere riportato a `COMPLETED` (rifiuto deterministico on-chain); la revisione clinica e' riservata esclusivamente ad `AUDITOR_ROLE` tramite `resolveOrAuditBatch(batchId, BatchStatus.AUDITED)`, garantendo immutabilita' degli stati terminali e piena tracciabilita' dell'audit.
