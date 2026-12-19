using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Asn1.X9;

namespace CrypTool.Plugins.ECDSADomainParameters
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("ECDSA Domain Parameters", "ParameterTooltip", "ECDSADomainParameters/userdoc.xml", new[] { "ECDSADomainParameters/ecdsadomainpara.png" })]
    [ComponentCategory(ComponentCategory.CiphersModernAsymmetric)]
    public class ECDSADomainParameters : ICrypComponent
    {
        #region Data Properties
        /*[PropertyInfo(Direction.OutputData, "Prime p", "The prime number p, defining the finite field for the elliptic curve.")]
        public string prime { get; set; }

        [PropertyInfo(Direction.OutputData, "Curve Parameter a", "The coefficient a in the elliptic curve equation.")]
        public string pA { get; set; }

        [PropertyInfo(Direction.OutputData, "Curve Parameter b", "The coefficient b in the elliptic curve equation.")]
        public string pB { get; set; }*/

        [PropertyInfo(Direction.OutputData, "Curve Parameters p, a, b", "The curve parameters p, a, and b combined into one string.")]
        public string CurvePAB { get; set; }

        /*[PropertyInfo(Direction.OutputData, "Generator Gx", "Generated generator point G x-coordinate.")]
        public BigInteger GeneratorGx { get; set; }

        [PropertyInfo(Direction.OutputData, "Generator Gy", "Generated generator point G y-coordinate.")]
        public BigInteger GeneratorGy { get; set; }*/
        [PropertyInfo(Direction.OutputData, "Generator G", "Generated generator point G as a combined coordinate string.")]
        public string GeneratorG { get; set; }

        [PropertyInfo(Direction.OutputData, "Order n", "Generated curve order n.")]
        public BigInteger OrderN { get; set; }

        #endregion

        #region Settings

        private readonly ECDSADomainParametersSettings settings = new ECDSADomainParametersSettings();

        public ISettings Settings => settings;

        public System.Windows.Controls.UserControl Presentation => null;

        #endregion

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public void Execute()
        {
            GuiLogMessage($"Starting execution with settings: CurveName={settings.CurveName}", NotificationLevel.Info);

            try
            {
                GenerateParameters();
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating ECDSA parameters: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void GenerateParameters()
        {
            GuiLogMessage($"Starting parameter generation with CurveName={settings.CurveName}", NotificationLevel.Info);

            try
            {
                X9ECParameters curveParams;
                switch (settings.CurveName)
                {
                    case 0:
                        curveParams = ECNamedCurveTable.GetByName("secp256k1");
                        break;
                    case 1:
                        curveParams = ECNamedCurveTable.GetByName("secp384r1");
                        break;
                    case 2:
                        curveParams = ECNamedCurveTable.GetByName("secp521r1");
                        break;
                    default:
                        throw new ArgumentException("Unsupported curve name.");
                }

                if (curveParams == null)
                {
                    throw new ArgumentException("Curve parameters could not be found.");
                }

                var generator = curveParams.G;
                //prime = $"{curveParams.Curve.Field.Characteristic.ToString(16)}";
                //pA = $"{curveParams.Curve.A}";
                //pB = $"{curveParams.Curve.B}";
                GeneratorG = $"({generator.XCoord.ToBigInteger().ToString(16)}, {generator.YCoord.ToBigInteger().ToString(16)})";
                OrderN = curveParams.N;
                CurvePAB = $"{curveParams.Curve.Field.Characteristic.ToString(16)}, {curveParams.Curve.A}, {curveParams.Curve.B}";

                // Notify the system that properties have changed
                //OnPropertyChanged(nameof(prime));
                //OnPropertyChanged(nameof(pA));
                //OnPropertyChanged(nameof(pB));
                OnPropertyChanged(nameof(CurvePAB));
                OnPropertyChanged(nameof(GeneratorG));
                OnPropertyChanged(nameof(OrderN));

                GuiLogMessage("Parameter generation completed successfully.", NotificationLevel.Info);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error generating ECDSA parameters: {ex.Message}", NotificationLevel.Error);
            }
        }

        private void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        public void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }

        public void Dispose() { }
        public void Initialize()
        {
            GuiLogMessage($"Initializing with default values.", NotificationLevel.Info);
        }
        public void PostExecution() { }
        public void PreExecution() { }
        public void Stop() { }
        public void WriteOutput(string output, NotificationLevel type) { }
    }
}