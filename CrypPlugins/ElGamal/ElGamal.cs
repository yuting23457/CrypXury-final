using System;
using System.Numerics;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.ElGamal
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ElGamal.Properties.Resources", "PluginCaption", "PluginTooltip", "ElGamal/userdoc.xml", new[] { "ElGamal/images/ElGamal.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ElGamal : ICrypComponent, INotifyPropertyChanged
    {
        [PropertyInfo(Direction.InputData, "Prime (p)", "Prime number p")]
        public BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.InputData, "Generator (g)", "Generator g")]
        public BigInteger GeneratorG { get; set; }

        [PropertyInfo(Direction.InputData, "PublicKey (y)", "Public key y")]
        public BigInteger PublicKeyY { get; set; }

        [PropertyInfo(Direction.InputData, "PrivateKey (x)", "Private key x")]
        public BigInteger PrivateKeyX { get; set; }

        [PropertyInfo(Direction.InputData, "Plaintext", "Plaintext to encrypt")]
        public BigInteger Plaintext { get; set; }

        [PropertyInfo(Direction.InputData, "Ciphertext C1", "Ciphertext C1 to decrypt")]
        public BigInteger CiphertextC1 { get; set; }

        [PropertyInfo(Direction.InputData, "Ciphertext C2", "Ciphertext C2 to decrypt")]
        public BigInteger CiphertextC2 { get; set; }

        [PropertyInfo(Direction.OutputData, "Ciphertext C1", "Generated ciphertext C1")]
        public BigInteger OutputCiphertextC1 { get; set; }

        [PropertyInfo(Direction.OutputData, "Ciphertext C2", "Generated ciphertext C2")]
        public BigInteger OutputCiphertextC2 { get; set; }

        [PropertyInfo(Direction.OutputData, "Decrypted Text", "Decrypted text")]
        public BigInteger DecryptedText { get; set; }

        private ElGamalSettings _settings;

        public ISettings Settings
        {
            get => _settings;
            set => _settings = (ElGamalSettings)value;
        }

        public void Execute()
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Execute method started.", this, NotificationLevel.Debug));
            OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(0.0, 1.0)); // 設置進度為 0%

            if (_settings == null)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Settings are not initialized.", this, NotificationLevel.Error));
                return;
            }

            if (_settings.OperationMode == ElGamalSettings.Mode.Encrypt)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Starting encryption...", this, NotificationLevel.Info));
                Encrypt();
                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); // 設置進度為 100%
            }
            else
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Starting decryption...", this, NotificationLevel.Info));
                Decrypt();
                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); // 設置進度為 100%
            }
        }


        private void Encrypt()
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Starting encryption...", this, NotificationLevel.Info));
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"PrimeP: {PrimeP}, GeneratorG: {GeneratorG}, PublicKeyY: {PublicKeyY}, PrivateKeyX: {PrivateKeyX}, Plaintext: {Plaintext}, CiphertextC1: {CiphertextC1}, CiphertextC2: {CiphertextC2}", this, NotificationLevel.Debug));

            if (Plaintext >= PrimeP)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error: Plaintext M ({Plaintext}) is greater than or equal to prime p ({PrimeP}). Encryption cannot proceed.", this, NotificationLevel.Error));
                return;
            }

            try
            {
                BigInteger k = GenerateRandomPrivateKey(PrimeP);
                BigInteger c1 = ModPow(GeneratorG, k, PrimeP);
                BigInteger c2 = (ModPow(PublicKeyY, k, PrimeP) * Plaintext) % PrimeP;

                OutputCiphertextC1 = c1;
                OnPropertyChanged(nameof(OutputCiphertextC1));

                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(0.5, 1.0)); // 進度設置為 50%


                OutputCiphertextC2 = c2;
                OnPropertyChanged(nameof(OutputCiphertextC2));

                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); // 進度設置為 100%
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Encryption complete. C1={OutputCiphertextC1}, C2={OutputCiphertextC2}", this, NotificationLevel.Info));
            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during encryption: {ex.Message}", this, NotificationLevel.Error));
            }
        }

        private void Decrypt()
        {
            try
            {
                BigInteger s = ModPow(CiphertextC1, PrivateKeyX, PrimeP);

                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(0.5, 1.0)); // 進度設置為 50%

                BigInteger sInv = ModInverse(s, PrimeP);
                BigInteger decrypted = (CiphertextC2 * sInv) % PrimeP;

                DecryptedText = decrypted;
                OnPropertyChanged(nameof(DecryptedText));

                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(1.0, 1.0)); // 進度設置為 100%
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Decryption complete. Decrypted text: {DecryptedText}", this, NotificationLevel.Info));
            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during decryption: {ex.Message}", this, NotificationLevel.Error));
            }
        }

        private static BigInteger GenerateRandomPrivateKey(BigInteger p)
        {
            Random rng = new Random();
            byte[] bytes = p.ToByteArray();
            BigInteger privateKey;
            do
            {
                rng.NextBytes(bytes);
                privateKey = new BigInteger(bytes);
            } while (privateKey <= 1 || privateKey >= p - 1);

            return privateKey;
        }

        private static BigInteger ModPow(BigInteger baseValue, BigInteger exponent, BigInteger modulus)
        {
            BigInteger result = 1;
            baseValue = baseValue % modulus;
            while (exponent > 0)
            {
                if ((exponent & 1) == 1)
                    result = (result * baseValue) % modulus;
                exponent >>= 1;
                baseValue = (baseValue * baseValue) % modulus;
            }
            return result;
        }

        private static BigInteger ModInverse(BigInteger a, BigInteger m)
        {
            BigInteger m0 = m, t, q;
            BigInteger x0 = 0, x1 = 1;

            if (m == 1)
                return 0;

            while (a > 1)
            {
                q = a / m;
                t = m;

                m = a % m;
                a = t;
                t = x0;

                x0 = x1 - q * x0;
                x1 = t;
            }

            if (x1 < 0)
                x1 += m0;

            return x1;
        }

        public void Initialize()
        {
            if (_settings == null)
            {
                _settings = new ElGamalSettings();
            }
        }

        public void Dispose() { }
        public void Stop() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Pause() { }
        public void Resume() { }

        public UserControl Presentation => null;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
