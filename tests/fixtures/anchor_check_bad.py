import os


def run(value):
    eval(value)
    os.system("rm -rf " + value)
