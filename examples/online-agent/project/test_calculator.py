import unittest

from calculator import add


class CalculatorTests(unittest.TestCase):
    def test_addition(self):
        self.assertEqual(add(2, 3), 5)
        self.assertEqual(add(-4, 7), 3)
        self.assertEqual(add(0, 9), 9)


if __name__ == '__main__':
    unittest.main()
