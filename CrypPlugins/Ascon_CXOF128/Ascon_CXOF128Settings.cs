
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.Ascon_CXOF128
{
    public class Ascon_CXOF128Settings : ISettings
    {
        private int outputLength = 32;
        private int rounds = 12;

        [TaskPane("Output Length",
            "Length of XOF output (bytes)",
            null, 0, false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger, 1, 1024)]
        public int OutputLength
        {
            get => outputLength;
            set { outputLength = value; OnPropertyChanged("OutputLength"); }
        }

        [TaskPane("Rounds",
            "Permutation rounds",
            null, 1, false,
            ControlType.ComboBox,
            new string[] { "6", "12" })]
        public int Rounds
        {
            get => rounds;
            set { rounds = value; OnPropertyChanged("Rounds"); }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
            => PropertyChanged?.Invoke(this,
                new PropertyChangedEventArgs(name));

        public void Initialize() { }
    }
}