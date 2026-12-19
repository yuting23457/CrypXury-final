using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace CrypTool.Plugins.EdDSASignature
{
    [PluginBase.Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("EdDSA", "EdDSA Plugin for Signing and Verifying", "EdDSASignature/userdoc.xml", new[] { "EdDSASignature/eddsa.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class EdDSASignature : ICrypComponent
    {
        private readonly EdDSASignatureSettings _settings = new EdDSASignatureSettings();

        [PropertyInfo(Direction.InputData, "Curve", "The elliptic curve to use for EdDSA (Ed25519 or Ed448).")]
        public string Curve { get; set; }

        [PropertyInfo(Direction.InputData, "Private Key", "The private key for signing, as a hex string.")]
        public string PrivateKey { get; set; }

        [PropertyInfo(Direction.InputData, "Public Key", "The public key for verification, as a hex string.")]
        public string PublicKey { get; set; }

        [PropertyInfo(Direction.InputData, "Message", "The message to be signed or verified.")]
        public byte[] Message { get; set; }

        [PropertyInfo(Direction.InputData, "Signature", "The signature to be verified.")]
        public byte[] Signature { get; set; }

        [PropertyInfo(Direction.OutputData, "Generated Signature", "The signature generated after signing.")]
        public byte[] GeneratedSignature { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Result", "Indicates whether the verification was valid.")]
        public bool VerificationResult { get; set; }

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);

            if (Message == null || Message.Length == 0)
            {
                GuiLogMessage("Message is null or empty. Please provide a valid message.", NotificationLevel.Error);
                return;
            }

            if (_settings.Action == 0) // Sign
            {
                if (string.IsNullOrEmpty(PrivateKey))
                {
                    GuiLogMessage("Private Key is null or empty. Please provide a valid private key.", NotificationLevel.Error);
                    return;
                }

                GeneratedSignature = SignMessage(Curve, Message, PrivateKey);
                OnPropertyChanged(nameof(GeneratedSignature));
            }
            else // Verify
            {
                if (Signature == null || Signature.Length == 0)
                {
                    GuiLogMessage("Signature is null or empty. Please provide a valid signature.", NotificationLevel.Error);
                    return;
                }

                if (string.IsNullOrEmpty(PublicKey))
                {
                    GuiLogMessage("Public Key is null or empty. Please provide a valid public key.", NotificationLevel.Error);
                    return;
                }

                bool isValid = VerifySignature(Curve, Message, Signature, PublicKey);
                VerificationResult = isValid;
                OnPropertyChanged(nameof(VerificationResult));
            }

            ProgressChanged(1, 1);
        }

        private byte[] SignMessage(string curve, byte[] message, string privateKeyHex)
        {
            try
            {
                if (string.IsNullOrEmpty(privateKeyHex))
                {
                    throw new ArgumentException("Private key cannot be null or empty.");
                }

                byte[] privateKey = HexStringToByteArray(privateKeyHex);

                if (curve == "Ed25519")
                {
                    if (privateKey.Length != 32) // Ed25519 私鑰應為 32 bytes
                    {
                        throw new ArgumentException("Invalid Ed25519 private key length. Expected 32 bytes.");
                    }

                    var privateKeyParams = new Ed25519PrivateKeyParameters(privateKey, 0);
                    var signer = new Ed25519Signer();
                    signer.Init(true, privateKeyParams);
                    signer.BlockUpdate(message, 0, message.Length);
                    return signer.GenerateSignature();
                }
                else if (curve == "Ed448")
                {
                    if (privateKey.Length != 57) // Ed448 私鑰應為 57 bytes
                    {
                        throw new ArgumentException("Invalid Ed448 private key length. Expected 57 bytes.");
                    }

                    var privateKeyParams = new Ed448PrivateKeyParameters(privateKey, 0);
                    var signer = new Ed448Signer(new byte[0]); // 使用空的 context
                    signer.Init(true, privateKeyParams);
                    signer.BlockUpdate(message, 0, message.Length);
                    return signer.GenerateSignature();
                }
                else
                {
                    throw new ArgumentException("Unsupported curve: " + curve);
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during signing: {ex.Message}", NotificationLevel.Error);
                return null;
            }
        }

        private bool VerifySignature(string curve, byte[] message, byte[] signature, string publicKeyHex)
        {
            try
            {
                if (string.IsNullOrEmpty(publicKeyHex))
                {
                    throw new ArgumentException("Public key cannot be null or empty.");
                }

                if (signature == null || signature.Length == 0)
                {
                    throw new ArgumentException("Signature cannot be null or empty.");
                }

                byte[] publicKey = HexStringToByteArray(publicKeyHex);

                if (curve == "Ed25519")
                {
                    if (publicKey.Length != 32)
                    {
                        throw new ArgumentException("Invalid Ed25519 public key length. Expected 32 bytes.");
                    }

                    if (signature.Length != 64)
                    {
                        throw new ArgumentException("Invalid Ed25519 signature length. Expected 64 bytes.");
                    }

                    var publicKeyParams = new Ed25519PublicKeyParameters(publicKey, 0);
                    var verifier = new Ed25519Signer();
                    verifier.Init(false, publicKeyParams);
                    verifier.BlockUpdate(message, 0, message.Length);
                    return verifier.VerifySignature(signature);
                }
                else if (curve == "Ed448")
                {
                    if (publicKey.Length != 57)
                    {
                        throw new ArgumentException("Invalid Ed448 public key length. Expected 57 bytes.");
                    }

                    if (signature.Length != 114)
                    {
                        throw new ArgumentException("Invalid Ed448 signature length. Expected 114 bytes.");
                    }

                    var publicKeyParams = new Ed448PublicKeyParameters(publicKey, 0);
                    var verifier = new Ed448Signer(new byte[0]); // 使用空的 context
                    verifier.Init(false, publicKeyParams);
                    verifier.BlockUpdate(message, 0, message.Length);
                    return verifier.VerifySignature(signature);
                }
                else
                {
                    throw new ArgumentException("Unsupported curve: " + curve);
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during verification: {ex.Message}", NotificationLevel.Error);
                return false;
            }
        }


        private byte[] HexStringToByteArray(string hex)
        {
            int length = hex.Length;
            byte[] result = new byte[length / 2];
            for (int i = 0; i < length; i += 2)
            {
                result[i / 2] = Convert.ToByte(hex.Substring(i, 2), 16);
            }
            return result;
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
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
    }
}
