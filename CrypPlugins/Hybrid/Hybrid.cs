using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Utilities.Encoders;
using System;
using System.Text;
using Org.BouncyCastle.Crypto.Modes.Gcm;
using Org.BouncyCastle.Crypto.Kems;

namespace CrypTool.Plugins.Hybrid
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ML-KEM+AES", "Post-quantum hybrid encryption/decryption using ML-KEM and AES", "HybridCipher/userdoc.xml", new[] { "CrypWin/images/default.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernSymmetric)]
    public class HybridCipher : ICrypComponent
    {
        private readonly HybridSettings _settings = new HybridSettings();
        // Input properties
        [PropertyInfo(Direction.InputData, "Message", "Input message to encrypt/decrypt")]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Encrypted Data", "Encrypted data for decryption (Base64 format)")]
        public string EncryptedData { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key", "ML-KEM public key for encryption (Base64 format)")]
        public string PublicKeyInput { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key", "ML-KEM private key for decryption (Base64 format)")]
        public string PrivateKeyInput { get; set; }

        [PropertyInfo(Direction.InputData, "Encapsulated Key", "Encapsulated key for decryption (Base64 format)")]
        public string EncapsulatedKeyInput { get; set; }

        [PropertyInfo(Direction.InputData, "Nonce", "GCM Nonce for decryption (Base64 format)")]
        public string NonceInput { get; set; }

        [PropertyInfo(Direction.InputData, "Auth Tag", "GCM Authentication Tag for decryption (Base64 format)")]
        public string AuthTagInput { get; set; }

        // Output properties
        [PropertyInfo(Direction.OutputData, "Output", "Encrypted/Decrypted result")]
        public string Output { get; set; }

        [PropertyInfo(Direction.OutputData, "Encapsulated Key", "Encapsulated key data (Base64 format)")]
        public string EncapsulatedKeyOutput { get; set; }

        [PropertyInfo(Direction.OutputData, "Nonce Output", "GCM Nonce (Base64 format)")]
        public string NonceOutput { get; set; }

        [PropertyInfo(Direction.OutputData, "Auth Tag Output", "GCM Authentication Tag (Base64 format)")]
        public string AuthTagOutput { get; set; }

        public ISettings Settings => _settings;
        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                var param = GetMLKemParameters();
                if (_settings.Action == 0) // Encryption
                {
                    if (string.IsNullOrEmpty(Message))
                    {
                        GuiLogMessage("Message input is required for encryption.", NotificationLevel.Error);
                        return;
                    }
                    if (string.IsNullOrEmpty(PublicKeyInput))
                    {
                        GuiLogMessage("Public key input is required for encryption.", NotificationLevel.Error);
                        return;
                    }
                    PerformEncryption(param);
                }
                else // Decryption
                {
                    if (string.IsNullOrEmpty(EncryptedData))
                    {
                        GuiLogMessage("Encrypted data input is required for decryption.", NotificationLevel.Error);
                        return;
                    }
                    if (string.IsNullOrEmpty(PrivateKeyInput) || string.IsNullOrEmpty(EncapsulatedKeyInput) ||
                        string.IsNullOrEmpty(NonceInput) || string.IsNullOrEmpty(AuthTagInput))
                    {
                        GuiLogMessage("All decryption parameters (Private Key, Encapsulated Key, Nonce, Auth Tag) are required for decryption.", NotificationLevel.Error);
                        return;
                    }
                    PerformDecryption(param);
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"An error occurred during execution: {ex.Message}", NotificationLevel.Error);
                return;
            }
            ProgressChanged(1, 1);
        }

        private byte[] DeriveAESKey(byte[] sharedSecret, int keyLength)
        {
            var digest = DigestUtilities.GetDigest("SHA-256");
            digest.BlockUpdate(sharedSecret, 0, sharedSecret.Length);
            byte[] hash = new byte[digest.GetDigestSize()];
            digest.DoFinal(hash, 0);

            byte[] key = new byte[keyLength];
            Array.Copy(hash, 0, key, 0, Math.Min(keyLength, hash.Length));
            return key;
        }

        private int GetAESKeyLength()
        {
            switch (_settings.AesKeySize)
            {
                case 0: // AES-128
                    return 16;
                case 1: // AES-192
                    return 24;
                case 2: // AES-256
                    return 32;
                default:
                    return 16; // Default to AES-128
            }
        }

        private MLKemParameters GetMLKemParameters()
        {
            switch (_settings.MlkemType)
            {
                case 0:
                    return MLKemParameters.ml_kem_512;
                case 1:
                    return MLKemParameters.ml_kem_768;
                case 2:
                    return MLKemParameters.ml_kem_1024;
                default:
                    return MLKemParameters.ml_kem_512;
            }
        }

        private void PerformEncryption(MLKemParameters param)
        {
            // 重建公鑰
            byte[] publicKeyBytes = Convert.FromBase64String(PublicKeyInput);
            MLKemPublicKeyParameters publicKey = MLKemPublicKeyParameters.FromEncoding(param, publicKeyBytes);

            // 初始化 encapsulator
            var encapsulator = new MLKemEncapsulator(param);
            encapsulator.Init(publicKey);

            // 準備封裝輸出緩衝區
            byte[] encapsulatedKey = new byte[encapsulator.EncapsulationLength];
            byte[] sharedSecret = new byte[encapsulator.SecretLength];

            // 執行封裝
            encapsulator.Encapsulate(
                encapsulatedKey, 0, encapsulatedKey.Length,
                sharedSecret, 0, sharedSecret.Length);

            // 根據設定獲取AES密鑰長度
            int aesKeyLength = GetAESKeyLength();
            byte[] aesKey = DeriveAESKey(sharedSecret, aesKeyLength);

            // 生成隨機 nonce
            var random = new SecureRandom();
            byte[] nonce = new byte[12];
            random.NextBytes(nonce);

            // 使用 AES-GCM 加密
            var aesEngine = new AesEngine();
            var gcmCipher = new GcmBlockCipher(aesEngine);
            var keyParam = new KeyParameter(aesKey);
            var gcmParams = new AeadParameters(keyParam, 128, nonce);
            gcmCipher.Init(true, gcmParams);

            byte[] inputBytes = Encoding.UTF8.GetBytes(Message);
            byte[] cipherText = new byte[gcmCipher.GetOutputSize(inputBytes.Length)];
            int len = gcmCipher.ProcessBytes(inputBytes, 0, inputBytes.Length, cipherText, 0);
            gcmCipher.DoFinal(cipherText, len);

            // 分離密文和認證標籤
            int actualCipherTextLength = cipherText.Length - 16;
            byte[] actualCipherText = new byte[actualCipherTextLength];
            byte[] authTag = new byte[16];
            Array.Copy(cipherText, 0, actualCipherText, 0, actualCipherTextLength);
            Array.Copy(cipherText, actualCipherTextLength, authTag, 0, 16);

            // 設定輸出
            Output = Convert.ToBase64String(actualCipherText);
            EncapsulatedKeyOutput = Convert.ToBase64String(encapsulatedKey);
            NonceOutput = Convert.ToBase64String(nonce);
            AuthTagOutput = Convert.ToBase64String(authTag);

            OnPropertyChanged(nameof(Output));
            OnPropertyChanged(nameof(EncapsulatedKeyOutput));
            OnPropertyChanged(nameof(NonceOutput));
            OnPropertyChanged(nameof(AuthTagOutput));

            string aesMode = _settings.AesKeySize == 0 ? "AES-128" : _settings.AesKeySize == 1 ? "AES-192" : "AES-256";
            string kemType = _settings.MlkemType == 0 ? "ML-KEM-512" : _settings.MlkemType == 1 ? "ML-KEM-768" : "ML-KEM-1024";
            GuiLogMessage($"{kemType} + {aesMode}-GCM encryption completed successfully.", NotificationLevel.Info);
        }

        private void PerformDecryption(MLKemParameters param)
        {
            try
            {
                byte[] cipherText = Convert.FromBase64String(EncryptedData);
                byte[] privateKeyBytes = Convert.FromBase64String(PrivateKeyInput);
                byte[] encapsulatedKey = Convert.FromBase64String(EncapsulatedKeyInput);
                byte[] nonce = Convert.FromBase64String(NonceInput);
                byte[] authTag = Convert.FromBase64String(AuthTagInput);

                // 重建私鑰
                MLKemPrivateKeyParameters privateKey = MLKemPrivateKeyParameters.FromEncoding(param, privateKeyBytes);

                // 初始化 decapsulator
                var decapsulator = new MLKemDecapsulator(param);
                decapsulator.Init(privateKey);

                // 準備解封裝輸出緩衝區
                byte[] sharedSecret = new byte[decapsulator.SecretLength];

                // 執行解封裝
                decapsulator.Decapsulate(
                    encapsulatedKey, 0, encapsulatedKey.Length,
                    sharedSecret, 0, sharedSecret.Length);

                // 根據設定獲取AES密鑰長度
                int aesKeyLength = GetAESKeyLength();
                byte[] aesKey = DeriveAESKey(sharedSecret, aesKeyLength);

                // 重組完整的密文（密文 + 認證標籤）
                byte[] fullCipherText = new byte[cipherText.Length + authTag.Length];
                Array.Copy(cipherText, 0, fullCipherText, 0, cipherText.Length);
                Array.Copy(authTag, 0, fullCipherText, cipherText.Length, authTag.Length);

                // 使用 AES-GCM 解密
                var aesEngine = new AesEngine();
                var gcmCipher = new GcmBlockCipher(aesEngine);
                var keyParam = new KeyParameter(aesKey);
                var gcmParams = new AeadParameters(keyParam, 128, nonce);
                gcmCipher.Init(false, gcmParams);

                byte[] plainText = new byte[gcmCipher.GetOutputSize(fullCipherText.Length)];
                int len = gcmCipher.ProcessBytes(fullCipherText, 0, fullCipherText.Length, plainText, 0);
                int finalLen = gcmCipher.DoFinal(plainText, len);

                byte[] actualPlainText = new byte[len + finalLen];
                Array.Copy(plainText, 0, actualPlainText, 0, len + finalLen);
                Output = Encoding.UTF8.GetString(actualPlainText);
                OnPropertyChanged(nameof(Output));

                string aesMode = _settings.AesKeySize == 0 ? "AES-128" : _settings.AesKeySize == 1 ? "AES-192" : "AES-256";
                string kemType = _settings.MlkemType == 0 ? "ML-KEM-512" : _settings.MlkemType == 1 ? "ML-KEM-768" : "ML-KEM-1024";
                GuiLogMessage($"{kemType} + {aesMode}-GCM decryption completed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Decryption failed: {ex.Message}", NotificationLevel.Error);
            }
        }

        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }


    }

}