using CrypTool.PluginBase;
using System.ComponentModel;
using System.Numerics;

public class ElGamalKeyGeneratorSettings : ISettings
{
    private BigInteger _primeP;
    private BigInteger _generatorG;

    public BigInteger PrimeP
    {
        get => _primeP;
        set
        {
            if (_primeP != value)
            {
                _primeP = value;
                OnPropertyChanged(nameof(PrimeP));
            }
        }
    }

    public BigInteger GeneratorG
    {
        get => _generatorG;
        set
        {
            if (_generatorG != value)
            {
                _generatorG = value;
                OnPropertyChanged(nameof(GeneratorG));
            }
        }
    }

    public void Initialize() { }

    public event PropertyChangedEventHandler PropertyChanged;

    protected void OnPropertyChanged(string name)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
