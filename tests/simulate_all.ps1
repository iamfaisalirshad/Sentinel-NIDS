Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)
python main.py --demo --scenario $args[0]
