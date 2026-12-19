using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC;
using System.Windows.Controls;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Generators;

namespace CrypTool.Plugins.ECDSAKeyGenerator
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ECDSA Key Generator", "Generate ECDSA keys", "ECDSAKeyGenerator/userdoc.xml", new[] { "ECDSAKeyGenerator/ecdsakeygen.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ECDSAKeyGenerator : ICrypComponent
    {
        #region Private Variables

        private readonly ECDSAKeyGeneratorSettings _settings = new ECDSAKeyGeneratorSettings();

        #endregion

        #region Data Properties

        /* [PropertyInfo(Direction.InputData, "Prime p", "The prime number p, defining the finite field for the elliptic curve.")]
         public string Prime { get; set; }

         [PropertyInfo(Direction.InputData, "Curve Parameter a", "The coefficient a in the elliptic curve equation.")]
         public string CurveA { get; set; }

         [PropertyInfo(Direction.InputData, "Curve Parameter b", "The coefficient b in the elliptic curve equation.")]
         public string CurveB { get; set; }*/
        [PropertyInfo(Direction.InputData, "Curve Parameters p, a, b", "The curve parameters p, a, and b combined into one string.")]
        public string CurvePAB { get; set; }

        [PropertyInfo(Direction.InputData, "Generator G", "Generator point G as a combined coordinate string.")]
        public string GeneratorG { get; set; }

        [PropertyInfo(Direction.InputData, "Order n", "Curve order n.")]
        public BigInteger OrderN { get; set; }

        [PropertyInfo(Direction.OutputData, "Public Key Q", "Generated public key Q.")]
        public string PublicKeyQ { get; set; }

        [PropertyInfo(Direction.OutputData, "Private Key d", "Generated private key d.")]
        public string PrivateKeyD { get; set; }

        #endregion

        #region IPlugin Members

        public ISettings Settings => _settings;

        public UserControl Presentation => null;

        public void PreExecution() { }

        [Obsolete]
        public void Execute()
        {
            try
            {
                // Parse generator point G
                if (string.IsNullOrWhiteSpace(GeneratorG))
                {
                    throw new ArgumentException("GeneratorG is not set.");
                }

                GeneratorG = GeneratorG.Trim('(', ')');
                string[] coordinates = GeneratorG.Split(',');

                if (coordinates.Length != 2)
                {
                    throw new ArgumentException("Invalid format for GeneratorG. Expected format: (x,y).");
                }

                BigInteger Gx;
                BigInteger Gy;

                try
                {
                    Gx = new BigInteger(coordinates[0].Trim(), 16);
                    Gy = new BigInteger(coordinates[1].Trim(), 16);
                }
                catch (FormatException ex)
                {
                    throw new ArgumentException("Error parsing generator coordinates.", ex);
                }
                string[] pab = CurvePAB.Split(',');
                var p = new BigInteger(pab[0].Trim(), 16);
                var a = new BigInteger(pab[1].Trim(), 16);
                var b = new BigInteger(pab[2].Trim(), 16);

                // Create elliptic curve
                var curve = new FpCurve(p, a, b);
                var pointG = curve.CreatePoint(Gx, Gy);
                var domainParams = new ECDomainParameters(curve, pointG, OrderN);

                // Generate key pair
                var keyGenParams = new ECKeyGenerationParameters(domainParams, new SecureRandom());
                var keyGen = new ECKeyPairGenerator("ECDSA");
                keyGen.Init(keyGenParams);
                var keyPair = keyGen.GenerateKeyPair();

                // Extract keys
                var privateKey = (ECPrivateKeyParameters)keyPair.Private;
                PrivateKeyD = $"{privateKey.D}";


                var publicKey = (ECPublicKeyParameters)keyPair.Public;
                PublicKeyQ = $"({publicKey.Q.XCoord.ToBigInteger().ToString(16)}, {publicKey.Q.YCoord.ToBigInteger().ToString(16)})";

                OnPropertyChanged(nameof(PrivateKeyD));
                OnPropertyChanged(nameof(PublicKeyQ));
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during key generation: {ex.Message}", NotificationLevel.Error);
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
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(value, max));
        }

        #endregion
    }
}