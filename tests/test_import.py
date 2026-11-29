import pcapmbo


def test_version():
    assert isinstance(pcapmbo.__version__, str)
    assert pcapmbo.__version__
