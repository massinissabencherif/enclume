# Image de calcul de l'Enclume (Calculateur) : même base et même durcissement que enclume-python.
# Base : python:3.12-slim (Python 3.12.16, Debian 13), empreinte relevée le 2026-12-17.
FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN pip install --no-cache-dir numpy==2.5.5 scipy==1.18.1 sympy==1.14.0 \
 && python -c "import numpy, scipy, sympy; print('numpy', numpy.__version__, 'scipy', scipy.__version__, 'sympy', sympy.__version__)" \
 && find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true
USER 65534:65534
WORKDIR /travail
