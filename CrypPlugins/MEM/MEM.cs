using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.MEM
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("MEM.Properties.Resources", "PluginCaption", "PluginTooltip", "MEM/userdoc.xml", new[] { "MEM/images/MEM.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class MEM : ICrypComponent, INotifyPropertyChanged
    {
        private MEMSettings settings;

        [PropertyInfo(Direction.InputData, "Base Value", "The base value for the modular exponentiation.")]
        public string BaseValue { get; set; }

        [PropertyInfo(Direction.InputData, "Exponent", "The exponent value for the modular exponentiation.")]
        public string Exponent { get; set; }

        [PropertyInfo(Direction.InputData, "Modulus", "The modulus value for the modular exponentiation.")]
        public string Modulus { get; set; }
        
        private long result;
        [PropertyInfo(Direction.OutputData, "Result", "The result of the modular exponentiation.")]
        public long Result
        {
            get { return result; }
            set
            {
                if (result != value)
                {
                    result = value;
                    OnPropertyChanged(nameof(Result));
                }
            }
        }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
            settings = new MEMSettings();
        }

        public void UpdateSettings()
        {
            settings = new MEMSettings();
        }

        public void PreExecution() {}

        public void PostExecution() {}

        public void Execute()
        {
            try
            {
                long baseValue = long.Parse(BaseValue);
                long exponent = long.Parse(Exponent);
                long modulus = long.Parse(Modulus);

                Result = ModularExponentiation.LeftToRightBinaryMethod(baseValue, exponent, modulus);

                OnPluginStatusChanged?.Invoke(this, new StatusEventArgs(StatusChangedMode.ImageUpdate, 0));
                LogMessage($"Result: {Result}", NotificationLevel.Info);

                OnPluginProgressChanged?.Invoke(this, new PluginProgressEventArgs(100, 100));
            }
            catch (Exception ex)
            {
                OnPluginStatusChanged?.Invoke(this, new StatusEventArgs(StatusChangedMode.ImageUpdate, 0));
                LogMessage(ex.Message, NotificationLevel.Error);
            }
        }

        protected virtual void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }



        public void Dispose(){}

        public void Stop() {}

        public UserControl Presentation => null;

        public ISettings Settings => settings;

        public static class ModularExponentiation
        {
            public static long LeftToRightBinaryMethod(long baseValue, long exponent, long modulus)
            {
                if (modulus == 1)
                    return 0; 

                long result = 1;
                baseValue = baseValue % modulus;

                while (exponent > 0)
                {
                    if ((exponent % 2) == 1)
                        result = (result * baseValue) % modulus;

                    exponent = exponent >> 1; // Exponent divided by 2
                    baseValue = (baseValue * baseValue) % modulus; // Square the base
                }

                return result;
            }
        }

        private void LogMessage(string message, NotificationLevel logLevel)
        {
            OnGuiLogNotificationOccured?.Invoke(this, new GuiLogEventArgs(message, this, logLevel));
        }
    }

    public class MEMSettings : ISettings, INotifyPropertyChanged
    {
        private string baseValue = "2";
        private string exponent = "10";
        private string modulus = "1000";

        [Category("Settings")]
        [DisplayName("Base Value")]
        [Description("The base value for the modular exponentiation.")]
        public string BaseValue
        {
            get { return baseValue; }
            set
            {
                if (baseValue != value)
                {
                    baseValue = value;
                    OnPropertyChanged(nameof(BaseValue));
                }
            }
        }

        [Category("Settings")]
        [DisplayName("Exponent")]
        [Description("The exponent value for the modular exponentiation.")]
        public string Exponent
        {
            get { return exponent; }
            set
            {
                if (exponent != value)
                {
                    exponent = value;
                    OnPropertyChanged(nameof(Exponent));
                }
            }
        }

        [Category("Settings")]
        [DisplayName("Modulus")]
        [Description("The modulus value for the modular exponentiation.")]
        public string Modulus
        {
            get { return modulus; }
            set
            {
                if (modulus != value)
                {
                    modulus = value;
                    OnPropertyChanged(nameof(Modulus));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize() {}

        public void Update() {}

        protected virtual void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }
    }
}
