using System;
using System.Numerics;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System.Security.Cryptography;

namespace CrypTool.Plugins.ElGamalSignature
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ElGamalSignature.Properties.Resources", "PluginCaption", "PluginTooltip", "ElGamalSignature/userdoc.xml", new[] { "ElGamalSignature/images/sign.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ElGamalSignature: ICrypComponent
    {
        public enum Mode
        {
            Sign,
            Verify
        }

        [PropertyInfo(Direction.InputData, "Message", "Message to sign or verify")]
        public BigInteger Message { get; set; }

        [PropertyInfo(Direction.InputData, "PrivateKey (x)", "Private key for signing")]
        public BigInteger PrivateKeyX { get; set; }

        [PropertyInfo(Direction.InputData, "PublicKey (y)", "Public key for verification")]
        public BigInteger PublicKeyY { get; set; }

        [PropertyInfo(Direction.InputData, "Prime (p)", "Prime number p")]
        public BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.InputData, "Generator (g)", "Generator g")]
        public BigInteger GeneratorG { get; set; }

        [PropertyInfo(Direction.InputData, "Signature (r)", "Signature r")]
        public BigInteger SignatureR { get; set; }

        [PropertyInfo(Direction.InputData, "Signature (s)", "Signature s")]
        public BigInteger SignatureS { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature (r)", "Generated signature r")]
        public BigInteger OutputSignatureR { get; set; }

        [PropertyInfo(Direction.OutputData, "Signature (s)", "Generated signature s")]
        public BigInteger OutputSignatureS { get; set; }

        [PropertyInfo(Direction.OutputData, "Verification Result", "The result of the signature verification (true for success, false for failure)", false)]
        public bool VerificationResult { get; set; }


        private ElGamalSignatureSettings _settings;

        public ISettings Settings
        {
            get => _settings;
            set => _settings = (ElGamalSignatureSettings)value;
        }

        public void Execute()
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Starting ElGamal signature/verification...", this, NotificationLevel.Info));

            try
            {
                if (PrimeP == 0 || GeneratorG == 0)
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Prime p or generator g not provided.", this, NotificationLevel.Error));
                    return;
                }

                if (_settings.OperationMode == Mode.Sign)
                {
                    (OutputSignatureR, OutputSignatureS) = SignMessage(Message, PrivateKeyX, PrimeP, GeneratorG);
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Signature generated: R={OutputSignatureR}, S={OutputSignatureS}", this, NotificationLevel.Info));

                    OnPropertyChanged(nameof(OutputSignatureR));
                    OnPropertyChanged(nameof(OutputSignatureS));
                }
                else if (_settings.OperationMode == Mode.Verify)
                {
                    bool isValid = VerifySignature(Message, SignatureR, SignatureS, PublicKeyY, PrimeP, GeneratorG); // 改過了!!

                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"M = {Message}, r = {SignatureR}, s = {SignatureS}, y = {PublicKeyY}, p = {PrimeP}, g = {GeneratorG}", this, NotificationLevel.Info));

                    VerificationResult = isValid;
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Signature verification result: {isValid}", this, NotificationLevel.Info));

                    OnPropertyChanged(nameof(VerificationResult));
                }

            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during signature/verification: {ex.Message}", this, NotificationLevel.Error));
            }
        }

        private (BigInteger, BigInteger) SignMessage(BigInteger message, BigInteger privateKey, BigInteger p, BigInteger g)
        {
            BigInteger k = GenerateRandomK(p);
            BigInteger r = ModPow(g, k, p);
            BigInteger kInv = ModInverse(k, p - 1);
            BigInteger s = (kInv * (message - (privateKey * r))) % (p - 1);
            if (s < 0) s += (p - 1); // Ensure non-negative

            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"k = {k}, r = {r}, kInv = {kInv}, s = {s}", this, NotificationLevel.Info));
            return (r, s);
        }

        private bool VerifySignature(BigInteger message, BigInteger r, BigInteger s, BigInteger publicKey, BigInteger p, BigInteger g)
        {
            if (r <= 0 || r >= p || s <= 0 || s >= (p - 1))
            {
                return false;
            }

            BigInteger v1 = (ModPow(publicKey, r, p) * ModPow(r, s, p)) % p;
            BigInteger v2 = ModPow(g, message, p);

            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"v1 = {v1} / v2 = {v2}", this, NotificationLevel.Info));

            return v1 == v2;
        }

        private BigInteger GenerateRandomK(BigInteger p)
        {
            byte[] bytes = p.ToByteArray();
            BigInteger k;
            using (var rng = new RNGCryptoServiceProvider())
            {
                do
                {
                    rng.GetBytes(bytes);
                    k = new BigInteger(bytes); // 保證k在(1, p-1)且和p-1互質
                   
                } while (k <= 1 || k >= p - 1 || Gcd(k, p - 1) != 1);
            }
            return k;
        }

        private BigInteger Gcd(BigInteger a, BigInteger b)
        {
            while (b != 0)
            {
                BigInteger t = b;
                b = a % b;
                a = t;
            }
            return a;
        }



        private BigInteger ModPow(BigInteger baseValue, BigInteger exponent, BigInteger modulus)
        {
            return BigInteger.ModPow(baseValue, exponent, modulus);
        }

        private BigInteger ModInverse(BigInteger a, BigInteger m)
        {
            BigInteger x0 = 0, x1 = 1, m0 = m;
            if (m == 1) return 0;

            while (a > 1)
            {
                BigInteger q = a / m;
                BigInteger t = m;

                m = a % m;
                a = t;

                t = x0;
                x0 = x1 - q * x0;
                x1 = t;
            }

            if (x1 < 0) x1 += m0;

            return x1;
        }


        public void Initialize() {
            _settings = new ElGamalSignatureSettings(); // Ensure settings are initialized
        }

        public void Dispose() { }

        public void Stop() { }

        public void PreExecution() { }

        public void PostExecution() { }

        public void Pause() { }

        public void Resume() { }

        public UserControl Presentation => null;

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}