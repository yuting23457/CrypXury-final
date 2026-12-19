using System;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using System.IO;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.RSA_Encrypt_OAEP_byte
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("RSA Encrypt (OAEP)", "Encrypts data using RSA with OAEP (SHA-256)",
        "RSA_EncryptOAEP/userdoc.xml", new[] { "RSA_EncryptOAEP/Images/encrypt.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class RSA_EncryptOAEP : ICrypComponent
    {
        private RSA_Encrypt_OAEP_byteSettings settings = new RSA_Encrypt_OAEP_byteSettings();

        #region Private Variables
        private string publicKeyPem;
        private byte[] plaintextBytes;
        private byte[] ciphertextBytes;
        #endregion

        #region Data Properties

        [PropertyInfo(Direction.InputData, "Public Key (PEM)", "RSA public key in PEM format")]
        public string PublicKeyPem
        {
            get => publicKeyPem;
            set
            {
                publicKeyPem = value;
                OnPropertyChanged("PublicKeyPem");
            }
        }

        [PropertyInfo(Direction.InputData, "Plaintext (Bytes)", "Plaintext as raw byte array")]
        public byte[] PlaintextBytes
        {
            get => plaintextBytes;
            set
            {
                plaintextBytes = value;
                OnPropertyChanged("PlaintextBytes");
            }
        }

        [PropertyInfo(Direction.OutputData, "Ciphertext (Bytes)", "Ciphertext as raw byte array")]
        public byte[] CiphertextBytes
        {
            get => ciphertextBytes;
            set
            {
                ciphertextBytes = value;
                OnPropertyChanged("CiphertextBytes");
            }
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings => null;

        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(PublicKeyPem))
                    throw new ArgumentException("Public key cannot be empty.");

                if (PlaintextBytes == null || PlaintextBytes.Length == 0)
                    throw new ArgumentException("Plaintext bytes cannot be empty.");

                // Read and parse PEM public key
                AsymmetricKeyParameter publicKey;
                using (var reader = new StringReader(PublicKeyPem))
                {
                    PemReader pemReader = new PemReader(reader);
                    object obj = pemReader.ReadObject();

                    if (obj is AsymmetricKeyParameter keyParam)
                    {
                        publicKey = keyParam;
                    }
                    else if (obj is Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo keyInfo)
                    {
                        publicKey = PublicKeyFactory.CreateKey(keyInfo);
                    }
                    else
                    {
                        throw new Exception("Invalid RSA public key format.");
                    }
                }

                // Initialize RSA OAEP (SHA-256) encryptor
                OaepEncoding rsaEngine = new OaepEncoding(
                    new RsaEngine(),
                    new Org.BouncyCastle.Crypto.Digests.Sha256Digest());

                rsaEngine.Init(true, publicKey);

                byte[] encrypted = rsaEngine.ProcessBlock(PlaintextBytes, 0, PlaintextBytes.Length);

                CiphertextBytes = encrypted;
                OnPropertyChanged("CiphertextBytes");

                GuiLogMessage("RSA OAEP encryption completed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during RSA OAEP encryption: {ex.Message}", NotificationLevel.Error);
            }
        }

        public void PostExecution() { }

        public void Stop() { }

        public void Initialize() { }

        public void Dispose() { }

        #endregion

        #region Event Handling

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

        #endregion
    }
}
