# Planner

# About

A collaborative capstone project designed to help create and manage large-scale projects.

# Requirements

Requires the following commands run to install all dependencies via pip:
"pip install Flask" for the Flask web application framework
"pip install passlib" for password encryption capabilities
"pip install requests" for HTTP requests

# Getting Started

Built on Python with Flask, please ensure that Flask is installed via pip for Python to launch the associated project, the commands in requirements will allow for this application to be launched and navigated via the localhost IP address and designated port (default is 5000).

Use "flask -A Planner run" from the project's root directory to run the project locally at URL: http://127.0.0.1:5000/ or "flask -A Planner run --debug" for additional debugging.

To enable AI functions, the API key must be added for Google Gemini within the local_secrets.py, or passed as an environmental variable through Azure
