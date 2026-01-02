#!/usr/bin/env python3
"""
DONGCHA CLI Main

Command-line interface using Click.
"""

import click
from pathlib import Path
from dongcha.core.engine import AnalysisEngine
from dongcha.core.registry import get_registry
from dongcha.reporting import get_reporter
from dongcha.integrations.gamba import GAMBAAdapter


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """DONGCHA - Binary Obfuscation Analysis Framework"""
    pass


@cli.command()
@click.argument('binary', type=click.Path(exists=True))
@click.option('--backend', default='radare2', help='Backend: radare2, ida, ghidra, auto')
@click.option('--profile', default='default', help='Profile: default, mobile, windows, iot')
@click.option('--output', '-o', default='report.json', help='Output file')
@click.option('--format', type=click.Choice(['json', 'md', 'html', 'sarif', 'bundle']), default='json')
@click.option('--techniques', '-t', multiple=True, help='Specific techniques to detect')
@click.option('--function', '-f', type=int, help='Specific function address (hex)')
@click.option('--cache/--no-cache', default=True, help='Use cache')
def detect(binary, backend, profile, output, format, techniques, function, cache):
    """Detect obfuscation techniques in binary"""
    click.echo(f"[*] Analyzing: {binary}")
    
    try:
        engine = AnalysisEngine(
            backend_name=backend,
            binary_path=binary,
            profile=profile,
            use_cache=cache,
        )
        
        func_addr = None
        if function:
            func_addr = function
        
        report = engine.analyze(
            binary_path=binary,
            func_addr=func_addr,
            techniques=list(techniques) if techniques else None,
        )
        
        # Generate report
        reporter = get_reporter(format)
        reporter.generate(report, output)
        
        click.echo(f"[+] Report saved to: {output}")
        report.print_summary()
        
        engine.close()
    except Exception as e:
        click.echo(f"[!] Error: {e}", err=True)
        raise click.Abort()


@cli.command()
@click.argument('binary', type=click.Path(exists=True))
@click.option('--technique', '-t', required=True, help='Technique to deobfuscate')
@click.option('--function', '-f', type=int, required=True, help='Function address (hex)')
@click.option('--mode', type=click.Choice(['annotate', 'normalize', 'patch']), default='annotate')
def deobfuscate(binary, technique, function, mode):
    """Deobfuscate binary"""
    click.echo(f"[*] Deobfuscating {technique} in function @ {function:#x}")
    
    try:
        engine = AnalysisEngine(
            backend_name='radare2',
            binary_path=binary,
        )
        
        success = engine.deobfuscate(
            func_addr=function,
            technique=technique,
            mode=mode,
        )
        
        if success:
            click.echo("[+] Deobfuscation completed")
        else:
            click.echo("[!] Deobfuscation failed")
        
        engine.close()
    except Exception as e:
        click.echo(f"[!] Error: {e}", err=True)
        raise click.Abort()


@cli.command()
@click.argument('directory', type=click.Path(exists=True, file_okay=False))
@click.option('--workers', default=4, help='Number of parallel workers')
@click.option('--output', '-o', default='batch_results', help='Output directory')
def batch(directory, workers, output):
    """Batch process multiple binaries"""
    click.echo(f"[*] Batch processing: {directory}")
    
    dir_path = Path(directory)
    output_path = Path(output)
    output_path.mkdir(parents=True, exist_ok=True)
    
    binaries = list(dir_path.glob("*.exe")) + list(dir_path.glob("*.so")) + list(dir_path.glob("*.dll"))
    
    click.echo(f"[*] Found {len(binaries)} binaries")
    
    for binary in binaries:
        try:
            click.echo(f"\n[*] Processing: {binary.name}")
            engine = AnalysisEngine(
                backend_name='radare2',
                binary_path=str(binary),
            )
            
            report = engine.analyze()
            
            output_file = output_path / f"{binary.stem}_report.json"
            report.save(str(output_file))
            
            click.echo(f"[+] Saved: {output_file}")
            engine.close()
        except Exception as e:
            click.echo(f"[!] Error processing {binary.name}: {e}")


@cli.command()
@click.option('--auto', is_flag=True, help='Update automatically without checking first')
def update_gamba(auto):
    """Update GAMBA++ to latest version from GitHub"""
    click.echo("[*] Checking for GAMBA++ updates...")
    
    try:
        adapter = GAMBAAdapter()
        
        if auto:
            click.echo("[*] Updating GAMBA++ automatically...")
            if adapter.update(auto=True):
                click.echo("[+] GAMBA++ updated successfully")
            else:
                click.echo("[!] Update failed")
        else:
            if adapter.check_for_updates():
                click.echo("[+] Updates available. Updating...")
                if adapter.update():
                    click.echo("[+] GAMBA++ updated successfully")
                else:
                    click.echo("[!] Update failed")
            else:
                click.echo("[+] GAMBA++ is up to date")
    except RuntimeError as e:
        click.echo(f"[!] GAMBA++ not found: {e}", err=True)
        click.echo("[*] Expected location: ../GAMBAplusplus relative to DONGCHA")
        click.echo("[*] Or set GAMBA_PATH environment variable")
    except Exception as e:
        click.echo(f"[!] Error: {e}", err=True)
        raise click.Abort()


if __name__ == '__main__':
    cli()

