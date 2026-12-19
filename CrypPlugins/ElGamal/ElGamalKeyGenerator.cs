using System;
using System.Numerics;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;
using System.Windows.Controls;
using System.Collections.Generic;
using System.Linq;

namespace CrypTool.Plugins.ElGamal
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ElGamal.Properties.Resources", "KeyCaption", "KeyTooltip", "ElGamal/userdoc.xml", new[] { "ElGamal/images/key.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ElGamalKeyGenerator : ICrypComponent, INotifyPropertyChanged
    {
        [PropertyInfo(Direction.InputData, "Prime (p)", "Prime number p", true)]
        public BigInteger PrimeP { get; set; }

        [PropertyInfo(Direction.InputData, "Generator (g)", "Generator g", true)]
        public BigInteger GeneratorG { get; set; }

        [PropertyInfo(Direction.OutputData, "PublicKey (y)", "Generated public key y", true)]
        public BigInteger PublicKey { get; set; }

        [PropertyInfo(Direction.OutputData, "PrivateKey (x)", "Generated private key x", true)]
        public BigInteger PrivateKey { get; set; }

        private ElGamalKeyGeneratorSettings _settings;

        public ISettings Settings
        {
            get => _settings;
            set => _settings = (ElGamalKeyGeneratorSettings)value;
        }

        public void Execute()
        {
            if (_settings == null)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("Settings are not initialized.", this, NotificationLevel.Error));
                return;
            }

            GenerateKeys();
        }


        /*private void GenerateKeys()
        {
            try
            {
                if (PrimeP == BigInteger.Zero || GeneratorG == BigInteger.Zero)
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("P and G must be set.", this, NotificationLevel.Error));
                    return;
                }

                BigInteger x = GenerateRandomPrivateKey(PrimeP);
                BigInteger y = ModPow(GeneratorG, x, PrimeP);

                PublicKey = y;
                OnPropertyChanged(nameof(PublicKey));

                PrivateKey = x;
                OnPropertyChanged(nameof(PrivateKey));

                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Key generation complete. P={PrimeP}, G={GeneratorG}, Y={PublicKey}, X={PrivateKey}", this, NotificationLevel.Info));
            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during key generation: {ex.Message}", this, NotificationLevel.Error));
            }
        }*/

        private void GenerateKeys()
        {
            try
            {
                if (PrimeP == BigInteger.Zero || GeneratorG == BigInteger.Zero)
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("P and G must be set.", this, NotificationLevel.Error));
                    return;
                }

                if (!IsPrime(PrimeP))
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("P must be a prime number.", this, NotificationLevel.Error));
                    return;
                }

                /*if (!IsPrimitiveRoot(GeneratorG, PrimeP))
                {
                    OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs("G must be a primitive root of P.", this, NotificationLevel.Error));
                    return;
                }*/

                BigInteger x = GenerateRandomPrivateKey(PrimeP);
                BigInteger y = ModPow(GeneratorG, x, PrimeP);

                PublicKey = y;
                OnPropertyChanged(nameof(PublicKey));

                PrivateKey = x;
                OnPropertyChanged(nameof(PrivateKey));

                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Key generation complete. P={PrimeP}, G={GeneratorG}, Y={PublicKey}, X={PrivateKey}", this, NotificationLevel.Info));
            }
            catch (Exception ex)
            {
                OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs($"Error during key generation: {ex.Message}", this, NotificationLevel.Error));
            }
        }

        /*private bool IsPrime(BigInteger p, int k = 5) // k為測試次數
        {
            if (p <= 1) return false;
            if (p <= 3) return true;
            if (p % 2 == 0) return false;

            Random rand = new Random();
            for (int i = 0; i < k; i++)
            {
                BigInteger a = 2 + (BigInteger)(rand.Next() % (p - 4));
                if (ModPow(a, p - 1, p) != 1)
                    return false;
            }
            return true;
        }*/

        private bool IsPrime(BigInteger n, int k = 5) // k為測試次數
        {
            if (n <= 1) return false;
            if (n <= 3) return true;
            if (n % 2 == 0) return false;

            BigInteger d = n - 1;
            int r = 0;
            while (d % 2 == 0)
            {
                d /= 2;
                r++;
            }

            Random rand = new Random();
            for (int i = 0; i < k; i++)
            {
                BigInteger a = 2 + (BigInteger)(rand.Next() % (n - 4));
                BigInteger x = ModPow(a, d, n);
                if (x == 1 || x == n - 1) continue;

                bool found = false;
                for (int j = 0; j < r - 1; j++)
                {
                    x = ModPow(x, 2, n);
                    if (x == n - 1)
                    {
                        found = true;
                        break;
                    }
                }
                if (!found) return false;
            }
            return true;
        }


        /*private bool IsPrimitiveRoot(BigInteger g, BigInteger p)
        {
            // calculate p-1 and its prime-factor
            BigInteger order = p - 1;
            List<BigInteger> factors = GetPrimeFactors(order);

            // check whether g is a primitive root
            foreach (BigInteger factor in factors)
            {
                BigInteger exponent = order / factor;
                // if g^(order/factor) ≡ 1 (mod p), then g isn't primitive root
                if (ModPow(g, exponent, p) == 1)
                {
                    return false; 
                }
            }
            return true;
        }*/


        private List<BigInteger> GetPrimeFactors(BigInteger n)
        {
            HashSet<BigInteger> factors = new HashSet<BigInteger>();

            for (BigInteger i = 2; i * i <= n; i++)
            {
                while (n % i == 0)
                {
                    factors.Add(i);
                    n /= i;
                }
            }

            if (n > 1)
                factors.Add(n);

            return factors.ToList();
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

        public void Initialize()
        {
            if (_settings == null)
            {
                _settings = new ElGamalKeyGeneratorSettings();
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
