import unittest
from app import products


class ProductTests(unittest.TestCase):
    def test_benign_search(self):
        self.assertEqual(len(products("hoodie")), 1)

    def test_lab_injection_is_reproducible(self):
        self.assertEqual(len(products("' OR 1=1 --")), 3)


if __name__ == "__main__":
    unittest.main()
