using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.PluginBase.Properties;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    [Author("CrypXplore Team", "your_email@example.com", "National Taichung University of Education", "")]
    [PluginInfo("TLS 1.2 Record Protocol", "實作符合 RFC 5246 規範的 TLS 1.2 紀錄層協定", "", new string[] { "TLS12Protocol/images/TLSRecordProtocol.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12RecordProtocol : ICrypComponent
    {
        #region Private Variables

        private readonly TLS12RecordProtocolSettings _settings = new TLS12RecordProtocolSettings();
        private byte[] _applicationData;
        private byte[] _sessionKey;
        private byte[] _encryptedRecord;
        private byte[] _macKey;

        private const int MAX_FRAGMENT_SIZE = 16384;

        #endregion

        #region Properties (輸入與輸出接腳)

        // 注意：這裡已經移除了原本的 ContentType 輸入接腳，改由 Settings 內部控制
        private byte[] _protocolVersion = new byte[] { 3, 3 };
        private ulong _sequenceNumber = 0;

        private string _isAuthenticated;

        [PropertyInfo(Direction.OutputData, "驗證結果 (Is Authenticated)", "判斷資料是否通過 MAC 驗證")]
        public string IsAuthenticated
        {
            get { return _isAuthenticated; }
            set { _isAuthenticated = value; OnPropertyChanged("IsAuthenticated"); }
        }

        [PropertyInfo(Direction.InputData, "Protocol Version", "TLS Protocol Version (e.g., {3, 3} for TLS 1.2)")]
        public byte[] ProtocolVersion
        {
            get { return _protocolVersion; }
            set { _protocolVersion = value; OnPropertyChanged("ProtocolVersion"); }
        }

        [PropertyInfo(Direction.InputData, "Sequence Number", "8-byte sequence number to prevent replay attacks")]
        public ulong SequenceNumber
        {
            get { return _sequenceNumber; }
            set { _sequenceNumber = value; OnPropertyChanged("SequenceNumber"); }
        }

        public ISettings Settings
        {
            get { return _settings; }
        }

        [PropertyInfo(Direction.InputData, "Application Data", "The plain text data to be transmitted.")]
        public byte[] ApplicationData
        {
            get { return _applicationData; }
            set { _applicationData = value; OnPropertyChanged("ApplicationData"); }
        }

        [PropertyInfo(Direction.InputData, "Session Key", "The symmetric key generated from Handshake.")]
        public byte[] SessionKey
        {
            get { return _sessionKey; }
            set { _sessionKey = value; OnPropertyChanged("SessionKey"); }
        }

        [PropertyInfo(Direction.InputData, "MAC Key", "The MAC key for generating HMAC (Required for Block and Stream ciphers)")]
        public byte[] MacKey
        {
            get { return _macKey; }
            set { _macKey = value; OnPropertyChanged("MacKey"); }
        }

        [PropertyInfo(Direction.OutputData, "Encrypted Record", "The final TLS ciphertext record with TLS Header.")]
        public byte[] EncryptedRecord
        {
            get { return _encryptedRecord; }
            set { _encryptedRecord = value; OnPropertyChanged("EncryptedRecord"); }
        }

        #endregion

        #region Helper Methods

        // 將設定檔的下拉選單轉換為實際的 byte 值
        private byte GetContentTypeByte()
        {
            switch (_settings.ContentType)
            {
                case TLS12RecordProtocolSettings.ContentTypeEnum.Alert: return 21;
                case TLS12RecordProtocolSettings.ContentTypeEnum.Handshake: return 22;
                case TLS12RecordProtocolSettings.ContentTypeEnum.ChangeCipherSpec: return 20;
                case TLS12RecordProtocolSettings.ContentTypeEnum.ApplicationData:
                default: return 23;
            }
        }

        #endregion

        #region ICrypComponent Members

        public void PreExecution()
        {
            _applicationData = null;
            _sessionKey = null;
            _encryptedRecord = null;
            _isAuthenticated = null;
        }

        public void Execute()
        {
            ProgressChanged(0, 100);

            if (_protocolVersion == null)
            {
                _protocolVersion = new byte[] { 3, 3 };
            }

            if (_applicationData == null || _sessionKey == null)
            {
                return;
            }

            if (_sessionKey.Length == 48)
            {
                byte[] demoAesKey = new byte[16];
                byte[] demoMacKey = new byte[32];

                Buffer.BlockCopy(_sessionKey, 0, demoAesKey, 0, 16);
                Buffer.BlockCopy(_sessionKey, 16, demoMacKey, 0, 32);

                _sessionKey = demoAesKey;
                _macKey = demoMacKey;
            }

            var cipher = _settings.SelectedCipher;

            if (cipher == TLS12RecordProtocolSettings.CipherAlgorithm.AES_GCM ||
                cipher == TLS12RecordProtocolSettings.CipherAlgorithm.AES_CBC)
            {
                if (_sessionKey.Length != 16 && _sessionKey.Length != 24 && _sessionKey.Length != 32)
                {
                    GuiLogMessage($"安全警告：AES 金鑰長度錯誤！目前為 {_sessionKey.Length} bytes。", NotificationLevel.Error);
                    return;
                }
            }

            if (_settings.Action == TLS12RecordProtocolSettings.ActionType.Encrypt)
            {
                List<byte> finalRecordStream = new List<byte>();
                int offset = 0;

                while (offset < _applicationData.Length)
                {
                    int fragmentLength = Math.Min(MAX_FRAGMENT_SIZE, _applicationData.Length - offset);
                    byte[] fragment = new byte[fragmentLength];
                    Buffer.BlockCopy(_applicationData, offset, fragment, 0, fragmentLength);

                    byte[] encryptedFragment = null;

                    switch (cipher)
                    {
                        case TLS12RecordProtocolSettings.CipherAlgorithm.AES_GCM:
                            encryptedFragment = ProcessAEADCipher(fragment, _sessionKey, cipher);
                            break;
                        case TLS12RecordProtocolSettings.CipherAlgorithm.AES_CBC:
                            encryptedFragment = ProcessBlockCipher(fragment, _sessionKey, cipher);
                            break;
                        case TLS12RecordProtocolSettings.CipherAlgorithm.RC4_128:
                            encryptedFragment = ProcessStreamCipher(fragment, _sessionKey);
                            break;
                        case TLS12RecordProtocolSettings.CipherAlgorithm.ChaCha20_Poly1305:
                            encryptedFragment = ProcessChaCha20Poly1305Cipher(fragment, _sessionKey);
                            break;
                    }

                    if (encryptedFragment != null)
                    {
                        byte[] header = new byte[5];
                        header[0] = GetContentTypeByte(); // 改由內部抓取
                        header[1] = _protocolVersion[0];
                        header[2] = _protocolVersion[1];

                        byte[] lenBytes = BitConverter.GetBytes((ushort)encryptedFragment.Length);
                        if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
                        header[3] = lenBytes[0];
                        header[4] = lenBytes[1];

                        finalRecordStream.AddRange(header);
                        finalRecordStream.AddRange(encryptedFragment);
                    }

                    offset += fragmentLength;
                    _sequenceNumber++;
                }

                EncryptedRecord = finalRecordStream.ToArray();
                IsAuthenticated = "N/A";
            }
            else if (_settings.Action == TLS12RecordProtocolSettings.ActionType.Decrypt)
            {
                if (_applicationData.Length < 5)
                {
                    GuiLogMessage("解密失敗：資料長度不足，缺少 TLS 標頭。", NotificationLevel.Error);
                    return;
                }

                // 讀取 TLS 標頭中的長度資訊 (第 4, 5 個 Byte)
                int payloadLength = (_applicationData[3] << 8) | _applicationData[4];

                if (_applicationData.Length < 5 + payloadLength)
                {
                    GuiLogMessage("解密失敗：封包長度不完整。", NotificationLevel.Error);
                    return;
                }

                // 脫去 5 Bytes 標頭，取出真正的密文部分
                byte[] actualPayload = new byte[payloadLength];
                Buffer.BlockCopy(_applicationData, 5, actualPayload, 0, payloadLength);

                switch (cipher)
                {
                    case TLS12RecordProtocolSettings.CipherAlgorithm.ChaCha20_Poly1305:
                        EncryptedRecord = DecryptChaCha20Poly1305Cipher(actualPayload, _sessionKey);
                        break;
                    case TLS12RecordProtocolSettings.CipherAlgorithm.AES_GCM:
                        EncryptedRecord = DecryptGcmCipher(actualPayload, _sessionKey);
                        break;
                    case TLS12RecordProtocolSettings.CipherAlgorithm.AES_CBC:
                        EncryptedRecord = DecryptBlockCipher(actualPayload, _sessionKey, _macKey);
                        break;
                    case TLS12RecordProtocolSettings.CipherAlgorithm.RC4_128:
                        EncryptedRecord = DecryptStreamCipher(actualPayload, _sessionKey, _macKey);
                        break;
                }
            }

            OnPropertyChanged("IsAuthenticated");
            ProgressChanged(100, 100);
        }

        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public UserControl Presentation
        {
            get { return null; }
        }

        #endregion

        #region Cipher Processing Methods

        private byte[] ProcessChaCha20Poly1305Cipher(byte[] plaintext, byte[] key)
        {
            if (key.Length != 32) return null;

            byte[] nonce = new byte[12];
            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);

            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0];
            aad[10] = _protocolVersion[1];

            byte[] lenBytes = BitConverter.GetBytes((ushort)plaintext.Length);
            if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
            Buffer.BlockCopy(lenBytes, 0, aad, 11, 2);

            try
            {
                var chacha = new ChaCha20Poly1305();
                var aeadParam = new AeadParameters(new KeyParameter(key), 128, nonce, aad);
                chacha.Init(true, aeadParam);

                byte[] cipherText = new byte[chacha.GetOutputSize(plaintext.Length)];
                int len = chacha.ProcessBytes(plaintext, 0, plaintext.Length, cipherText, 0);
                chacha.DoFinal(cipherText, len);

                return cipherText;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private byte[] DecryptGcmCipher(byte[] cipherText, byte[] key)
        {
            if (key.Length != 16 && key.Length != 32) return null;
            if (cipherText == null || cipherText.Length < 24)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            byte[] explicitNonce = new byte[8];
            Buffer.BlockCopy(cipherText, 0, explicitNonce, 0, 8);
            byte[] nonce = new byte[12];
            Buffer.BlockCopy(explicitNonce, 0, nonce, 4, 8);

            int actualCipherLength = cipherText.Length - 8;
            byte[] actualCipherText = new byte[actualCipherLength];
            Buffer.BlockCopy(cipherText, 8, actualCipherText, 0, actualCipherLength);
            int plainLength = actualCipherLength - 16;

            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);

            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0]; aad[10] = _protocolVersion[1];

            byte[] lenBytes = BitConverter.GetBytes((ushort)plainLength);
            if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
            Buffer.BlockCopy(lenBytes, 0, aad, 11, 2);

            try
            {
                var gcm = new Org.BouncyCastle.Crypto.Modes.GcmBlockCipher(new Org.BouncyCastle.Crypto.Engines.AesEngine());
                var aeadParam = new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
                    new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key), 128, nonce, aad);

                gcm.Init(false, aeadParam);
                byte[] plainText = new byte[gcm.GetOutputSize(actualCipherText.Length)];
                int len = gcm.ProcessBytes(actualCipherText, 0, actualCipherText.Length, plainText, 0);
                gcm.DoFinal(plainText, len);

                IsAuthenticated = "True";
                return plainText;
            }
            catch (Exception)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }
        }

        private byte[] DecryptStreamCipher(byte[] cipherText, byte[] sessionKey, byte[] macKey)
        {
            if (macKey == null) return null;
            if (cipherText == null || cipherText.Length < 32)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            var rc4Engine = new Org.BouncyCastle.Crypto.Engines.RC4Engine();
            rc4Engine.Init(false, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(sessionKey));

            byte[] payload = new byte[cipherText.Length];
            rc4Engine.ProcessBytes(cipherText, 0, cipherText.Length, payload, 0);

            int plainLength = payload.Length - 32;
            byte[] plainText = new byte[plainLength];
            byte[] receivedMac = new byte[32];

            Buffer.BlockCopy(payload, 0, plainText, 0, plainLength);
            Buffer.BlockCopy(payload, plainLength, receivedMac, 0, 32);

            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);
            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0]; aad[10] = _protocolVersion[1];
            byte[] lenBytes = BitConverter.GetBytes((short)plainLength);
            if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
            Buffer.BlockCopy(lenBytes, 0, aad, 11, 2);

            var hmac = new Org.BouncyCastle.Crypto.Macs.HMac(new Org.BouncyCastle.Crypto.Digests.Sha256Digest());
            hmac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(macKey));
            hmac.BlockUpdate(aad, 0, aad.Length);
            hmac.BlockUpdate(plainText, 0, plainText.Length);

            byte[] calculatedMac = new byte[hmac.GetMacSize()];
            hmac.DoFinal(calculatedMac, 0);

            if (!System.Linq.Enumerable.SequenceEqual(calculatedMac, receivedMac))
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            IsAuthenticated = "True";
            return plainText;
        }

        private byte[] DecryptBlockCipher(byte[] cipherText, byte[] sessionKey, byte[] macKey)
        {
            if (macKey == null) return null;
            if (cipherText == null || cipherText.Length < 32 || cipherText.Length % 16 != 0)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            byte[] iv = new byte[16];
            Buffer.BlockCopy(cipherText, 0, iv, 0, 16);

            int actualCipherLength = cipherText.Length - 16;
            byte[] actualCipherText = new byte[actualCipherLength];
            Buffer.BlockCopy(cipherText, 16, actualCipherText, 0, actualCipherLength);

            var cipher = new Org.BouncyCastle.Crypto.Modes.CbcBlockCipher(new Org.BouncyCastle.Crypto.Engines.AesEngine());
            cipher.Init(false, new Org.BouncyCastle.Crypto.Parameters.ParametersWithIV(
                new Org.BouncyCastle.Crypto.Parameters.KeyParameter(sessionKey), iv));

            byte[] payload = new byte[actualCipherLength];
            for (int i = 0; i < actualCipherLength; i += 16)
            {
                cipher.ProcessBlock(actualCipherText, i, payload, i);
            }

            int paddingValue = payload[payload.Length - 1];
            int totalPaddingLength = paddingValue + 1;

            if (totalPaddingLength > payload.Length || totalPaddingLength > 256)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            int macEndIndex = payload.Length - totalPaddingLength;
            int plainLength = macEndIndex - 32;

            if (plainLength < 0)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            byte[] plainText = new byte[plainLength];
            byte[] receivedMac = new byte[32];
            Buffer.BlockCopy(payload, 0, plainText, 0, plainLength);
            Buffer.BlockCopy(payload, plainLength, receivedMac, 0, 32);

            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);
            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0];
            aad[10] = _protocolVersion[1];

            byte[] lenBytes = BitConverter.GetBytes((ushort)plainLength);
            if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
            Buffer.BlockCopy(lenBytes, 0, aad, 11, 2);

            var hmac = new Org.BouncyCastle.Crypto.Macs.HMac(new Org.BouncyCastle.Crypto.Digests.Sha256Digest());
            hmac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(macKey));
            hmac.BlockUpdate(aad, 0, aad.Length);
            hmac.BlockUpdate(plainText, 0, plainText.Length);

            byte[] calculatedMac = new byte[hmac.GetMacSize()];
            hmac.DoFinal(calculatedMac, 0);

            if (!System.Linq.Enumerable.SequenceEqual(calculatedMac, receivedMac))
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            IsAuthenticated = "True";
            return plainText;
        }

        private byte[] ProcessAEADCipher(byte[] plaintext, byte[] key, TLS12RecordProtocolSettings.CipherAlgorithm algorithm)
        {
            if (key.Length != 16 && key.Length != 32) return plaintext;

            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);

            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0];
            aad[10] = _protocolVersion[1];

            byte[] lengthBytes = BitConverter.GetBytes((ushort)plaintext.Length);
            if (BitConverter.IsLittleEndian) Array.Reverse(lengthBytes);
            Buffer.BlockCopy(lengthBytes, 0, aad, 11, 2);

            byte[] nonce = new byte[12];
            byte[] explicitNonce = new byte[8];

            using (var rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
            {
                rng.GetBytes(explicitNonce);
            }
            Buffer.BlockCopy(explicitNonce, 0, nonce, 4, 8);

            var gcmBlockCipher = new GcmBlockCipher(new AesEngine());
            var parameters = new AeadParameters(new KeyParameter(key), 128, nonce, aad);
            gcmBlockCipher.Init(true, parameters);

            int outputSize = gcmBlockCipher.GetOutputSize(plaintext.Length);
            byte[] cipherTextWithTag = new byte[outputSize];

            int length = gcmBlockCipher.ProcessBytes(plaintext, 0, plaintext.Length, cipherTextWithTag, 0);
            gcmBlockCipher.DoFinal(cipherTextWithTag, length);

            byte[] encryptedRecord = new byte[8 + cipherTextWithTag.Length];
            Buffer.BlockCopy(explicitNonce, 0, encryptedRecord, 0, 8);
            Buffer.BlockCopy(cipherTextWithTag, 0, encryptedRecord, 8, cipherTextWithTag.Length);

            return encryptedRecord;
        }

        private byte[] DecryptChaCha20Poly1305Cipher(byte[] cipherText, byte[] key)
        {
            if (key.Length != 32) return null;
            if (cipherText == null || cipherText.Length < 16)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }

            byte[] nonce = new byte[12];
            byte[] aad = new byte[13];
            int plainLength = cipherText.Length - 16;

            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);

            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0]; aad[10] = _protocolVersion[1];

            byte[] lenBytes = BitConverter.GetBytes((ushort)plainLength);
            if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);
            Buffer.BlockCopy(lenBytes, 0, aad, 11, 2);

            try
            {
                var chacha = new ChaCha20Poly1305();
                var aeadParam = new AeadParameters(new KeyParameter(key), 128, nonce, aad);

                chacha.Init(false, aeadParam);
                byte[] plainText = new byte[chacha.GetOutputSize(cipherText.Length)];
                int len = chacha.ProcessBytes(cipherText, 0, cipherText.Length, plainText, 0);
                chacha.DoFinal(plainText, len);

                IsAuthenticated = "True";
                return plainText;
            }
            catch (Exception)
            {
                IsAuthenticated = "False";
                return new byte[0];
            }
        }

        private byte[] ProcessBlockCipher(byte[] plaintext, byte[] key, TLS12RecordProtocolSettings.CipherAlgorithm algorithm)
        {
            if (_macKey == null || key.Length == 0) return plaintext;

            int blockSize = 16;
            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);
            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0];
            aad[10] = _protocolVersion[1];

            byte[] lengthBytes = BitConverter.GetBytes((ushort)plaintext.Length);
            if (BitConverter.IsLittleEndian) Array.Reverse(lengthBytes);
            Buffer.BlockCopy(lengthBytes, 0, aad, 11, 2);

            byte[] mac;
            using (var hmac = new System.Security.Cryptography.HMACSHA256(_macKey))
            {
                byte[] macInput = new byte[aad.Length + plaintext.Length];
                Buffer.BlockCopy(aad, 0, macInput, 0, aad.Length);
                Buffer.BlockCopy(plaintext, 0, macInput, aad.Length, plaintext.Length);
                mac = hmac.ComputeHash(macInput);
            }

            int currentLength = plaintext.Length + mac.Length;
            int paddingLength = blockSize - ((currentLength + 1) % blockSize);
            if (paddingLength == blockSize) paddingLength = 0;

            byte[] padding = new byte[paddingLength + 1];
            for (int i = 0; i < padding.Length; i++)
            {
                padding[i] = (byte)paddingLength;
            }

            byte[] blockInput = new byte[plaintext.Length + mac.Length + padding.Length];
            Buffer.BlockCopy(plaintext, 0, blockInput, 0, plaintext.Length);
            Buffer.BlockCopy(mac, 0, blockInput, plaintext.Length, mac.Length);
            Buffer.BlockCopy(padding, 0, blockInput, plaintext.Length + mac.Length, padding.Length);

            byte[] iv = new byte[blockSize];
            using (var rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
            {
                rng.GetBytes(iv);
            }

            byte[] ciphertext;
            using (var aes = new System.Security.Cryptography.AesCryptoServiceProvider())
            {
                aes.Key = key;
                aes.IV = iv;
                aes.Mode = System.Security.Cryptography.CipherMode.CBC;
                aes.Padding = System.Security.Cryptography.PaddingMode.None;

                using (var encryptor = aes.CreateEncryptor())
                {
                    ciphertext = encryptor.TransformFinalBlock(blockInput, 0, blockInput.Length);
                }
            }

            byte[] encryptedRecord = new byte[iv.Length + ciphertext.Length];
            Buffer.BlockCopy(iv, 0, encryptedRecord, 0, iv.Length);
            Buffer.BlockCopy(ciphertext, 0, encryptedRecord, iv.Length, ciphertext.Length);

            return encryptedRecord;
        }

        private byte[] ProcessStreamCipher(byte[] data, byte[] key)
        {
            if (_macKey == null) return null;

            byte[] aad = new byte[13];
            byte[] seqBytes = BitConverter.GetBytes(_sequenceNumber);
            if (BitConverter.IsLittleEndian) Array.Reverse(seqBytes);
            Buffer.BlockCopy(seqBytes, 0, aad, 0, 8);

            aad[8] = GetContentTypeByte();
            aad[9] = _protocolVersion[0];
            aad[10] = _protocolVersion[1];

            byte[] lengthBytes = BitConverter.GetBytes((short)data.Length);
            if (BitConverter.IsLittleEndian) Array.Reverse(lengthBytes);
            Buffer.BlockCopy(lengthBytes, 0, aad, 11, 2);

            var hmac = new Org.BouncyCastle.Crypto.Macs.HMac(new Org.BouncyCastle.Crypto.Digests.Sha256Digest());
            hmac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(_macKey));

            hmac.BlockUpdate(aad, 0, aad.Length);
            hmac.BlockUpdate(data, 0, data.Length);

            byte[] mac = new byte[hmac.GetMacSize()];
            hmac.DoFinal(mac, 0);

            byte[] payload = new byte[data.Length + mac.Length];
            Buffer.BlockCopy(data, 0, payload, 0, data.Length);
            Buffer.BlockCopy(mac, 0, payload, data.Length, mac.Length);

            var rc4Engine = new Org.BouncyCastle.Crypto.Engines.RC4Engine();
            rc4Engine.Init(true, new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key));

            byte[] ciphertext = new byte[payload.Length];
            rc4Engine.ProcessBytes(payload, 0, payload.Length, ciphertext, 0);

            return ciphertext;
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        #endregion
    }
}